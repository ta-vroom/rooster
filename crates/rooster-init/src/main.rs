mod blkid;
#[cfg(feature = "clevis")]
mod clevis;
#[cfg(any(feature = "luks2", feature = "verity", feature = "lvm"))]
mod dm;
#[cfg(feature = "ssh")]
mod ed25519;
#[cfg(feature = "fido2")]
mod fido2;
mod fs;
mod log;
#[cfg(feature = "luks2")]
mod luks2;
#[cfg(feature = "lvm")]
mod lvm;
#[cfg(feature = "mdraid")]
mod mdraid;
#[cfg(feature = "ssh")]
mod mlkem768;
mod modules;
#[cfg(feature = "net")]
mod net;
#[cfg(any(feature = "fido2", feature = "ssh", feature = "clevis"))]
mod p256;
#[cfg(feature = "ssh")]
mod p384;
#[cfg(feature = "luks2")]
mod prompt;
mod shell;
#[cfg(feature = "ssh")]
mod ssh;
mod switch_root;
mod syscall;
#[cfg(feature = "tpm2")]
mod tpm2;
mod uevent;
#[cfg(feature = "verity")]
mod verity;

#[cfg(feature = "verity")]
use crate::blkid::probe_block_device;
use crate::blkid::{
    DeviceProbe, PartitionCache, ProbeOpts, UeventHint, matches_root_spec,
    probe_block_device_for_spec,
};
use crate::log::{Logger, debug_log};
use crate::modules::{KernelBackend, ModuleLoader};
#[cfg(feature = "ssh")]
use crate::ssh::{HostKey, SshUnlockServer, parse_authorized_keys, parse_openssh_private_key};
use crate::uevent::{Uevent, UeventListener};
use rooster_common::cmdline::{BootParams, IpConfig, RootSpec, parse_cmdline, parse_root_spec};
#[cfg(feature = "luks2")]
use rooster_common::cmdline::{KeyfileSource, LuksHeaderSource, LuksMapping};
#[cfg(feature = "ssh")]
use rooster_common::cmdline::{SshAuthorizedKeysSource, parse_ssh_authorized_keys_spec};
#[cfg(feature = "net")]
use rooster_common::cmdline::{parse_ipv4, parse_ipv4_cidr};
use rooster_common::config::{
    ExecHookConfig, HookActionSpec, InitConfig, InitHook, MountConfig, MountHookConfig,
    MountOptions, TmpfilesHookConfig, TmpfilesKind, parse_octal_mode, parse_tmpfiles_entry,
};
use rooster_common::features::{INIT_FEATURES_PREFIX, INIT_FEATURES_SUFFIX};
use std::fs as stdfs;
use std::fs::OpenOptions;
use std::io;
#[cfg(any(feature = "luks2", feature = "verity", feature = "ssh"))]
use std::io::Read;
use std::io::Write;
#[cfg(any(feature = "luks2", feature = "ssh"))]
use std::io::{Seek, SeekFrom};
#[cfg(feature = "ssh")]
use std::net::SocketAddr;
#[cfg(feature = "luks2")]
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
#[cfg(any(feature = "luks2", feature = "ssh"))]
use zeroize::Zeroizing;

const ENABLED_FEATURES: &[&str] = &[
    #[cfg(feature = "clevis")]
    "clevis",
    #[cfg(feature = "fido2")]
    "fido2",
    #[cfg(feature = "luks2")]
    "luks2",
    #[cfg(feature = "lvm")]
    "lvm",
    #[cfg(feature = "mdraid")]
    "mdraid",
    #[cfg(feature = "net")]
    "net",
    #[cfg(feature = "ssh")]
    "ssh",
    #[cfg(feature = "tpm2")]
    "tpm2",
    #[cfg(feature = "verity")]
    "verity",
];

const fn build_features_marker() -> [u8; 128] {
    let mut buf = [0u8; 128];
    let mut idx = 0usize;

    let mut p = 0usize;
    while p < INIT_FEATURES_PREFIX.len() {
        buf[idx] = INIT_FEATURES_PREFIX[p];
        idx += 1;
        p += 1;
    }

    let mut f = 0usize;
    while f < ENABLED_FEATURES.len() {
        if f > 0 {
            buf[idx] = b',';
            idx += 1;
        }
        let name = ENABLED_FEATURES[f].as_bytes();
        let mut c = 0usize;
        while c < name.len() {
            buf[idx] = name[c];
            idx += 1;
            c += 1;
        }
        f += 1;
    }

    buf[idx] = INIT_FEATURES_SUFFIX;
    buf
}

#[used]
static INIT_FEATURES_MARKER: [u8; 128] = build_features_marker();

fn compiled_features_str() -> &'static str {
    let marker = std::hint::black_box(&INIT_FEATURES_MARKER);
    let prefix_len = INIT_FEATURES_PREFIX.len();
    let end = marker[prefix_len..]
        .iter()
        .position(|&b| b == INIT_FEATURES_SUFFIX)
        .map(|rel| prefix_len + rel)
        .unwrap_or(prefix_len);
    std::str::from_utf8(&marker[prefix_len..end]).unwrap_or("")
}

pub(crate) fn read_init_config() -> InitConfig {
    stdfs::read_to_string("/etc/rooster.init.json")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn block_devices() -> Vec<String> {
    stdfs::read_dir("/sys/class/block")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

fn scan_existing_block_devices(
    spec: &RootSpec,
    probe_opts: ProbeOpts,
    cache: &mut StorageScanCache,
    part_cache: &mut PartitionCache,
    logger: &Logger,
) -> Option<DeviceProbe> {
    if let RootSpec::Path(p) = spec {
        let candidate = stdfs::canonicalize(p)
            .ok()
            .and_then(|c| {
                c.file_name()
                    .and_then(|n| n.to_str())
                    .map(ToString::to_string)
            })
            .or_else(|| {
                p.strip_prefix("/dev/")
                    .filter(|s| !s.contains('/'))
                    .map(ToString::to_string)
            });
        // Only the canonical basename can match a path. Retry missing nodes on
        // events and fallback scans instead of statting every unrelated disk.
        let name = candidate?;
        let probe = probe_block_device_for_spec(&name, spec, probe_opts, None, None, |_| {})?;
        return matches_root_spec(&probe, spec).then_some(probe);
    }

    let names = cache.devices.take().unwrap_or_else(block_devices);
    let block_dir = Path::new("/sys/class/block");
    let mut parts = Vec::new();
    let mut disks = Vec::new();
    for name in &names {
        if cache.recent_miss(name) {
            continue;
        }
        if block_dir.join(name).join("partition").exists() {
            parts.push(name);
        } else if !matches!(
            spec,
            RootSpec::PartUuid(_)
                | RootSpec::PartLabel(_)
                | RootSpec::GptAuto
                | RootSpec::GptAutoVar
                | RootSpec::GptAutoEsp
        ) {
            disks.push(name);
        }
    }

    for name in parts.into_iter().chain(disks) {
        if let Some(probe) =
            probe_block_device_for_spec(name, spec, probe_opts, None, Some(part_cache), |fs| {
                cache.record_miss(name, fs, probe_opts)
            })
        {
            debug_log!(
                logger,
                "probed {}: fs={:?} partuuid={:?}",
                probe.dev_path.display(),
                probe.fs.as_ref().map(|f| f.fs_type),
                probe.part_uuid
            );
            if matches_root_spec(&probe, spec) {
                return Some(probe);
            }
        }
    }
    cache.devices = Some(names);
    None
}

// One cache per discovery target. A UUID miss for one target must never hide
// a device from a later mount, resume, or unlock operation.
#[derive(Default)]
struct StorageScanCache {
    devices: Option<Vec<String>>,
    last_full_scan: Option<Instant>,
    misses: std::collections::HashMap<String, Instant>,
    #[cfg(feature = "mdraid")]
    non_md: std::collections::HashSet<String>,
    #[cfg(feature = "mdraid")]
    saw_md_member: bool,
    #[cfg(feature = "lvm")]
    non_lvm: std::collections::HashSet<String>,
    #[cfg(feature = "lvm")]
    saw_lvm_member: bool,
}

impl StorageScanCache {
    // Retry missing nodes promptly, but avoid forcing a full MD/LVM search
    // and re-reading partition tables on every short poll timeout.
    fn begin_fallback(&mut self) -> bool {
        self.devices = None;
        if self
            .last_full_scan
            .is_some_and(|at| at.elapsed() < Duration::from_millis(200))
        {
            return false;
        }
        self.last_full_scan = Some(Instant::now());
        true
    }

    fn recent_miss(&self, dev: &str) -> bool {
        self.misses
            .get(dev)
            .is_some_and(|at| at.elapsed() < Duration::from_millis(200))
    }

    fn invalidate(&mut self, dev: &str) {
        self.last_full_scan = None;
        self.devices = None;
        self.misses.remove(dev);
        #[cfg(feature = "mdraid")]
        self.non_md.remove(dev);
        #[cfg(feature = "lvm")]
        self.non_lvm.remove(dev);
    }

    fn record_miss(&mut self, dev: &str, fs: &crate::blkid::FsInfo, opts: ProbeOpts) {
        // Only positive filesystem identification is cacheable. Missing nodes,
        // short reads and unrecognized devices must remain eligible for retries.
        self.misses.insert(dev.to_owned(), Instant::now());
        #[cfg(feature = "lvm")]
        if fs.fs_type == "LVM2_member" {
            self.saw_lvm_member = true;
        } else {
            self.non_lvm.insert(dev.to_owned());
        }
        #[cfg(feature = "mdraid")]
        if fs.fs_type == "linux_raid_member" {
            self.saw_md_member = true;
        } else if opts.check_md_tail {
            // An inner filesystem alone cannot rule out a tail superblock.
            self.non_md.insert(dev.to_owned());
        }
        let _ = (fs, opts);
    }
}

fn assemble_storage(
    params: &BootParams,
    config: &InitConfig,
    spec: Option<&RootSpec>,
    force_scan: bool,
    loader: &mut ModuleLoader<KernelBackend>,
    cache: &mut StorageScanCache,
    logger: &Logger,
) -> bool {
    #[cfg(not(any(feature = "mdraid", feature = "lvm")))]
    {
        let _ = (params, config, spec, force_scan, loader, cache, logger);
        false
    }
    #[cfg(any(feature = "mdraid", feature = "lvm"))]
    {
        let _ = (config, spec, force_scan);
        let mut changed = false;
        #[cfg(feature = "mdraid")]
        {
            let should_md = force_scan
                || config.features.mdraid
                || !params.md_uuids.is_empty()
                || cache.saw_md_member
                || matches!(spec, Some(RootSpec::Path(p)) if p.starts_with("/dev/md"));
            if params.md_enabled
                && should_md
                && mdraid::assemble_mdraid(
                    params,
                    loader,
                    cache.devices.get_or_insert_with(block_devices),
                    &mut cache.non_md,
                    logger,
                ) > 0
            {
                cache.devices = None;
                changed = true;
            }
        }
        #[cfg(feature = "lvm")]
        {
            let should_lvm = force_scan
                || config.features.lvm
                || !params.lvm_vgs.is_empty()
                || !params.lvm_lvs.is_empty()
                || cache.saw_lvm_member
                || matches!(
                    spec,
                    Some(RootSpec::Path(p))
                        if p.starts_with("/dev/mapper/") || p.starts_with("/dev/dm-")
                );
            if params.lvm_enabled
                && should_lvm
                && lvm::assemble_lvm(
                    params,
                    loader,
                    cache.devices.get_or_insert_with(block_devices),
                    &mut cache.non_lvm,
                    logger,
                ) > 0
            {
                cache.devices = None;
                changed = true;
            }
        }
        changed
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_uevent_for_spec(
    ev: &Uevent,
    spec: &RootSpec,
    probe_opts: ProbeOpts,
    loader: &mut ModuleLoader<KernelBackend>,
    storage_cache: &mut StorageScanCache,
    part_cache: &mut PartitionCache,
    logger: &Logger,
) -> (Option<DeviceProbe>, bool) {
    if let Some(ref modalias) = ev.modalias {
        loader.load_by_modalias_async(modalias, Some(logger));
    }
    if ev.subsystem == "block"
        && matches!(ev.action.as_str(), "add" | "change" | "remove")
        && let Some(ref devname) = ev.devname
    {
        let short = devname.rsplit('/').next().unwrap_or(devname);
        storage_cache.invalidate(short);
        part_cache.invalidate(short);
        if ev.action == "remove" {
            return (None, false);
        }
        let hint = UeventHint {
            major_minor: ev.major.zip(ev.minor),
            partn: ev.partn,
            part_label: ev.partname.as_deref(),
        };
        if let Some(probe) = probe_block_device_for_spec(
            short,
            spec,
            probe_opts,
            Some(&hint),
            Some(part_cache),
            |fs| storage_cache.record_miss(short, fs, probe_opts),
        ) && matches_root_spec(&probe, spec)
        {
            return (Some(probe), true);
        }
        return (None, true);
    }
    (None, false)
}

#[allow(clippy::too_many_arguments)]
fn discover_block_device(
    spec: &RootSpec,
    probe_opts: ProbeOpts,
    params: &BootParams,
    config: &InitConfig,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> Option<DeviceProbe> {
    let mut storage_cache = StorageScanCache::default();
    let mut part_cache = PartitionCache::default();
    if let Some(found) = scan_existing_block_devices(
        spec,
        probe_opts,
        &mut storage_cache,
        &mut part_cache,
        logger,
    ) {
        return Some(found);
    }
    // Start netlink + background coldplug before storage assembly so uevents queue up immediately.
    let _ = listener.ensure_started_with_buses(loader.alias_bus_prefixes());
    if assemble_storage(
        params,
        config,
        Some(spec),
        false,
        loader,
        &mut storage_cache,
        logger,
    ) && let Some(found) = scan_existing_block_devices(
        spec,
        probe_opts,
        &mut storage_cache,
        &mut part_cache,
        logger,
    ) {
        return Some(found);
    }

    let deadline = Instant::now() + timeout;
    let mut fallback_ms = 10u64;
    let mut next_scan = Instant::now() + Duration::from_millis(fallback_ms);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let wait = remaining.min(next_scan.saturating_duration_since(Instant::now()));
        if !wait.is_zero() {
            let poll_ms = wait.as_nanos().div_ceil(1_000_000) as i32;
            match listener.poll_event(poll_ms) {
                Ok(Some(ev)) => {
                    let (found, mut saw_block) = handle_uevent_for_spec(
                        &ev,
                        spec,
                        probe_opts,
                        loader,
                        &mut storage_cache,
                        &mut part_cache,
                        logger,
                    );
                    if let Some(probe) = found {
                        return Some(probe);
                    }
                    // Bound coldplug batches even when the socket never becomes idle.
                    for _ in 1..32 {
                        if Instant::now() >= next_scan.min(deadline) {
                            break;
                        }
                        let Ok(Some(queued)) = listener.poll_event(0) else {
                            break;
                        };
                        let (q_found, q_block) = handle_uevent_for_spec(
                            &queued,
                            spec,
                            probe_opts,
                            loader,
                            &mut storage_cache,
                            &mut part_cache,
                            logger,
                        );
                        if let Some(probe) = q_found {
                            return Some(probe);
                        }
                        saw_block |= q_block;
                    }
                    if saw_block {
                        fallback_ms = 10;
                        next_scan =
                            next_scan.min(Instant::now() + Duration::from_millis(fallback_ms));
                        if assemble_storage(
                            params,
                            config,
                            Some(spec),
                            false,
                            loader,
                            &mut storage_cache,
                            logger,
                        ) && let Some(found) = scan_existing_block_devices(
                            spec,
                            probe_opts,
                            &mut storage_cache,
                            &mut part_cache,
                            logger,
                        ) {
                            return Some(found);
                        }
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    logger.warn(&format!("uevent poll error: {e}"));
                    thread::sleep(wait.min(Duration::from_millis(50)));
                }
            }
            continue;
        }
        let force = storage_cache.begin_fallback();
        if force {
            part_cache = PartitionCache::default();
        }
        debug_log!(logger, "storage fallback full={force}");
        // The target may now be present, even if the uevent was lost.
        if let Some(found) = scan_existing_block_devices(
            spec,
            probe_opts,
            &mut storage_cache,
            &mut part_cache,
            logger,
        ) {
            return Some(found);
        }
        if assemble_storage(
            params,
            config,
            Some(spec),
            force,
            loader,
            &mut storage_cache,
            logger,
        ) && let Some(found) = scan_existing_block_devices(
            spec,
            probe_opts,
            &mut storage_cache,
            &mut part_cache,
            logger,
        ) {
            return Some(found);
        }
        fallback_ms = (fallback_ms * 2).min(200);
        next_scan = Instant::now() + Duration::from_millis(fallback_ms);
    }

    // Final check must also recover from dropped notifications.
    storage_cache = StorageScanCache::default();
    part_cache = PartitionCache::default();
    let _ = assemble_storage(
        params,
        config,
        Some(spec),
        true,
        loader,
        &mut storage_cache,
        logger,
    );
    scan_existing_block_devices(
        spec,
        probe_opts,
        &mut storage_cache,
        &mut part_cache,
        logger,
    )
}

fn parse_mount_options(
    options: &[String],
    default_ro: bool,
    force_ro: bool,
) -> (libc::c_ulong, Option<String>) {
    let mut flags: libc::c_ulong = if default_ro {
        libc::MS_RDONLY as libc::c_ulong
    } else {
        0
    };

    let mut data_opts = Vec::new();
    for flag in options {
        match flag.as_str() {
            "ro" => flags |= libc::MS_RDONLY as libc::c_ulong,
            "rw" => flags &= !(libc::MS_RDONLY as libc::c_ulong),
            "nosuid" => flags |= libc::MS_NOSUID as libc::c_ulong,
            "nodev" => flags |= libc::MS_NODEV as libc::c_ulong,
            "noexec" => flags |= libc::MS_NOEXEC as libc::c_ulong,
            "sync" => flags |= libc::MS_SYNCHRONOUS as libc::c_ulong,
            "noatime" => flags |= libc::MS_NOATIME as libc::c_ulong,
            "nodiratime" => flags |= libc::MS_NODIRATIME as libc::c_ulong,
            "relatime" => flags |= libc::MS_RELATIME as libc::c_ulong,
            "bind" => flags |= libc::MS_BIND as libc::c_ulong,
            "rbind" => flags |= (libc::MS_BIND | libc::MS_REC) as libc::c_ulong,
            "nofail" => {}
            other => {
                if !other.is_empty() {
                    data_opts.push(other.to_string());
                }
            }
        }
    }

    if force_ro {
        flags |= libc::MS_RDONLY as libc::c_ulong;
    }

    let data = if data_opts.is_empty() {
        None
    } else {
        Some(data_opts.join(","))
    };
    (flags, data)
}

fn mount_with_fs_autoload(
    source: Option<&str>,
    target: &str,
    fstype: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) -> io::Result<()> {
    match syscall::mount(source, target, fstype, flags, data) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {
            if let Some(fs) = fstype {
                let _ = loader.load_module(fs, Some(logger));
                loader.load_by_modalias(&format!("fs-{fs}"), Some(logger));
                syscall::mount(source, target, fstype, flags, data)
            } else {
                Err(e)
            }
        }
        Err(e) => Err(e),
    }
}

fn mount_root(
    probe: &DeviceProbe,
    params: &BootParams,
    force_ro: bool,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) -> io::Result<libc::c_ulong> {
    let fstype = params
        .rootfstype
        .as_deref()
        .or_else(|| probe.fs.as_ref().map(|f| f.fs_type))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "could not determine root filesystem type for {} (pass rootfstype=)",
                    probe.dev_path.display()
                ),
            )
        })?;

    let (flags, data) = parse_mount_options(&params.rootflags, !params.rw, force_ro);

    let dev_str = probe.dev_path.to_string_lossy();
    debug_log!(
        logger,
        "mounting {} as {} ({}) onto /newroot",
        dev_str,
        fstype,
        if (flags & libc::MS_RDONLY as libc::c_ulong) != 0 {
            "ro"
        } else {
            "rw"
        }
    );

    mount_with_fs_autoload(
        Some(&dev_str),
        "/newroot",
        Some(fstype),
        flags,
        data.as_deref(),
        loader,
        logger,
    )?;
    Ok(flags)
}

fn resolve_newroot_target(newroot: &Path, target: &str) -> io::Result<PathBuf> {
    if !target.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("mount target '{target}' must be absolute"),
        ));
    }
    let mut resolved = newroot.to_path_buf();
    let mut has_component = false;
    for comp in Path::new(target).components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => {
                resolved.push(part);
                has_component = true;
            }
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid mount target '{target}'"),
                ));
            }
        }
    }
    if !has_component {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("mount target '{target}' cannot be '/'"),
        ));
    }
    Ok(resolved)
}

fn normalize_mount_target(target: &str) -> String {
    let parts: Vec<&str> = target
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn merge_extra_mounts(
    config_mounts: &[MountConfig],
    cmdline_mounts: &[MountConfig],
) -> Vec<MountConfig> {
    let mut merged = config_mounts.to_vec();
    for cm in cmdline_mounts {
        let norm = normalize_mount_target(&cm.target);
        if let Some(existing) = merged
            .iter_mut()
            .find(|m| normalize_mount_target(&m.target) == norm)
        {
            *existing = cm.clone();
        } else {
            merged.push(cm.clone());
        }
    }
    merged
}

fn is_pseudo_fstype(fs: &str) -> bool {
    matches!(
        fs,
        "tmpfs" | "overlay" | "ramfs" | "proc" | "sysfs" | "devtmpfs"
    )
}

fn preferred_mount_dev_path<'a>(spec: &'a RootSpec, probe: &'a DeviceProbe) -> &'a Path {
    match spec {
        RootSpec::Path(p) if p.starts_with("/dev/mapper/") => Path::new(p),
        _ => &probe.dev_path,
    }
}

#[allow(clippy::too_many_arguments)]
fn mount_extra_mounts(
    params: &BootParams,
    config: &InitConfig,
    probe_opts: ProbeOpts,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<()> {
    let mounts = merge_extra_mounts(&config.mounts, &params.mounts);
    for m in mounts {
        let t_mount = logger.timer_start();
        let res = (|| -> io::Result<()> {
            let target_path = resolve_newroot_target(Path::new("/newroot"), &m.target)?;
            let target_str = target_path.to_string_lossy().into_owned();
            let (flags, data) = parse_mount_options(&m.options, false, false);

            if (flags & (libc::MS_BIND as libc::c_ulong)) != 0 {
                if !target_path.exists() {
                    if stdfs::metadata(&m.source).is_ok_and(|meta| meta.is_file()) {
                        if let Some(parent) = target_path.parent() {
                            stdfs::create_dir_all(parent)?;
                        }
                        stdfs::OpenOptions::new()
                            .create(true)
                            .truncate(false)
                            .write(true)
                            .open(&target_path)?;
                    } else {
                        stdfs::create_dir_all(&target_path)?;
                    }
                }
                debug_log!(logger, "bind-mounting {} onto {}", m.source, target_str);
                syscall::mount(Some(&m.source), &target_str, None, flags, data.as_deref())?;
                return Ok(());
            }

            let pseudo_fs = m
                .fstype
                .as_deref()
                .filter(|fs| is_pseudo_fstype(fs))
                .or_else(|| {
                    (m.fstype.is_none() && is_pseudo_fstype(&m.source)).then_some(m.source.as_str())
                });

            if let Some(fstype) = pseudo_fs {
                if !target_path.exists() {
                    stdfs::create_dir_all(&target_path)?;
                }
                debug_log!(
                    logger,
                    "mounting {} as {} onto {}",
                    m.source,
                    fstype,
                    target_str
                );
                mount_with_fs_autoload(
                    Some(&m.source),
                    &target_str,
                    Some(fstype),
                    flags,
                    data.as_deref(),
                    loader,
                    logger,
                )?;
                return Ok(());
            }

            let spec = parse_root_spec(&m.source).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid mount source '{}'", m.source),
                )
            })?;
            let probe = discover_block_device(
                &spec, probe_opts, params, config, loader, listener, timeout, logger,
            )
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out waiting for mount source '{}'", m.source),
                )
            })?;
            let fstype = m
                .fstype
                .as_deref()
                .or_else(|| probe.fs.as_ref().map(|f| f.fs_type))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "could not determine filesystem type for {} (target {})",
                            probe.dev_path.display(),
                            m.target
                        ),
                    )
                })?;

            if !target_path.exists() {
                stdfs::create_dir_all(&target_path)?;
            }

            let dev_str = preferred_mount_dev_path(&spec, &probe).to_string_lossy();
            debug_log!(
                logger,
                "mounting {} as {} onto {}",
                dev_str,
                fstype,
                target_str
            );
            mount_with_fs_autoload(
                Some(&dev_str),
                &target_str,
                Some(fstype),
                flags,
                data.as_deref(),
                loader,
                logger,
            )?;
            Ok(())
        })();

        match res {
            Ok(()) => {
                logger.log_timing(&format!("mount.{}", m.target), t_mount);
            }
            Err(e) if !m.required => {
                logger.log_timing(&format!("mount.{} (failed-optional)", m.target), t_mount);
                logger.warn(&format!(
                    "optional mount {} -> {} failed ({e}); continuing",
                    m.source, m.target
                ));
            }
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("mount {} -> {}: {e}", m.source, m.target),
                ));
            }
        }
    }
    Ok(())
}

fn is_newroot_mountpoint(newroot: &Path, target: &str) -> io::Result<bool> {
    let target_path = resolve_newroot_target(newroot, target)?;
    let Ok(child_meta) = stdfs::metadata(&target_path) else {
        return Ok(false);
    };
    let Some(parent) = target_path.parent() else {
        return Ok(false);
    };
    let Ok(parent_meta) = stdfs::metadata(parent) else {
        return Ok(false);
    };
    Ok(child_meta.dev() != parent_meta.dev())
}

fn create_dir_all_with_mode(path: &Path, mode: Option<u32>) -> io::Result<()> {
    if !path.exists() {
        stdfs::create_dir_all(path)?;
        if let Some(m) = mode {
            stdfs::set_permissions(path, stdfs::Permissions::from_mode(m))?;
        }
    }
    Ok(())
}

fn apply_mode_and_owner(
    path: &Path,
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
) -> io::Result<()> {
    let is_symlink = stdfs::symlink_metadata(path)?.file_type().is_symlink();
    if !is_symlink && let Some(m) = mode {
        stdfs::set_permissions(path, stdfs::Permissions::from_mode(m))?;
    }
    if uid.is_some() || gid.is_some() {
        let c_path = std::ffi::CString::new(path.as_os_str().to_string_lossy().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in path"))?;
        let raw_uid = uid.map_or(!0 as libc::uid_t, |u| u as libc::uid_t);
        let raw_gid = gid.map_or(!0 as libc::gid_t, |g| g as libc::gid_t);
        let rc = unsafe { libc::lchown(c_path.as_ptr(), raw_uid, raw_gid) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn expand_tmpfiles_argument(arg: &str, uuid_source: &Path) -> io::Result<String> {
    if !arg.contains("%random_uuid_hex") && !arg.contains("%random_uuid") {
        return Ok(arg.to_string());
    }
    let raw_uuid = stdfs::read_to_string(uuid_source).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to read UUID from {}: {e}", uuid_source.display()),
        )
    })?;
    let trimmed_uuid = raw_uuid.trim().to_ascii_lowercase();
    let hex_uuid: String = trimmed_uuid.chars().filter(|&ch| ch != '-').collect();
    let mut expanded = arg
        .replace("%random_uuid_hex", &hex_uuid)
        .replace("%random_uuid", &trimmed_uuid);
    if !expanded.ends_with('\n') {
        expanded.push('\n');
    }
    Ok(expanded)
}

fn run_tmpfiles_hook(
    cfg: &TmpfilesHookConfig,
    newroot: &Path,
    uuid_source: &Path,
    logger: &Logger,
) -> io::Result<()> {
    if let Some(ref wm) = cfg.when_mounted
        && !is_newroot_mountpoint(newroot, wm)?
    {
        debug_log!(logger, "skipping tmpfiles hook: {} is not mounted", wm);
        return Ok(());
    }
    for line in &cfg.entries {
        let entry = parse_tmpfiles_entry(line)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let path = resolve_newroot_target(newroot, &entry.path)?;
        match entry.kind {
            TmpfilesKind::Dir => {
                stdfs::create_dir_all(&path)?;
                apply_mode_and_owner(&path, entry.mode, entry.uid, entry.gid)?;
            }
            TmpfilesKind::File => {
                let missing_or_empty = stdfs::metadata(&path).map_or(true, |m| m.len() == 0);
                if missing_or_empty {
                    if let Some(parent) = path.parent() {
                        stdfs::create_dir_all(parent)?;
                    }
                    if let Some(ref arg) = entry.argument {
                        let content = expand_tmpfiles_argument(arg, uuid_source)?;
                        let mut file = OpenOptions::new()
                            .write(true)
                            .create(true)
                            .truncate(true)
                            .open(&path)?;
                        file.write_all(content.as_bytes())?;
                    } else {
                        OpenOptions::new()
                            .write(true)
                            .create(true)
                            .truncate(false)
                            .open(&path)?;
                    }
                }
                apply_mode_and_owner(&path, entry.mode, entry.uid, entry.gid)?;
            }
            TmpfilesKind::Symlink => {
                if stdfs::symlink_metadata(&path).is_err() {
                    if let Some(parent) = path.parent() {
                        stdfs::create_dir_all(parent)?;
                    }
                    let target = entry.argument.as_deref().unwrap_or("");
                    symlink(target, &path)?;
                }
                apply_mode_and_owner(&path, entry.mode, entry.uid, entry.gid)?;
            }
            TmpfilesKind::Adjust => {
                if stdfs::symlink_metadata(&path).is_ok() {
                    apply_mode_and_owner(&path, entry.mode, entry.uid, entry.gid)?;
                }
            }
        }
    }
    Ok(())
}

fn run_mount_hook(
    idx: usize,
    cfg: &MountHookConfig,
    newroot: &Path,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) -> io::Result<()> {
    if let Some(ref wm) = cfg.when_mounted
        && !is_newroot_mountpoint(newroot, wm)?
    {
        debug_log!(
            logger,
            "skipping mount hook on {}: {} is not mounted",
            cfg.where_path,
            wm
        );
        return Ok(());
    }

    let options_vec = cfg
        .options
        .as_ref()
        .map(MountOptions::to_vec)
        .unwrap_or_default();
    let target_path = resolve_newroot_target(newroot, &cfg.where_path)?;
    let target_str = target_path.to_string_lossy().into_owned();
    let dir_mode = cfg
        .directory_mode
        .as_deref()
        .map(parse_octal_mode)
        .transpose()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let (mut flags, data) = parse_mount_options(&options_vec, false, false);
    let fstype = cfg
        .fs_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_bind = (flags & (libc::MS_BIND as libc::c_ulong)) != 0 || fstype == Some("bind");

    if is_bind {
        flags |= libc::MS_BIND as libc::c_ulong;
        let src_path = resolve_newroot_target(newroot, &cfg.what)?;
        if cfg.only_if_exists && stdfs::symlink_metadata(&src_path).is_err() {
            debug_log!(
                logger,
                "skipping bind mount {} -> {}: source missing",
                src_path.display(),
                target_str
            );
            return Ok(());
        }
        if cfg.only_if_nonempty && stdfs::metadata(&src_path).map_or(true, |m| m.len() == 0) {
            debug_log!(
                logger,
                "skipping bind mount {} -> {}: source missing or empty",
                src_path.display(),
                target_str
            );
            return Ok(());
        }
        if !target_path.exists() {
            if stdfs::metadata(&src_path).is_ok_and(|m| m.is_file()) {
                if let Some(parent) = target_path.parent() {
                    stdfs::create_dir_all(parent)?;
                }
                OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(&target_path)?;
            } else {
                create_dir_all_with_mode(&target_path, dir_mode)?;
            }
        }
        let src_str = src_path.to_string_lossy().into_owned();
        debug_log!(logger, "hook bind-mounting {} onto {}", src_str, target_str);
        return syscall::mount(Some(&src_str), &target_str, None, flags, data.as_deref());
    }

    if fstype == Some("overlay") {
        create_dir_all_with_mode(&target_path, dir_mode)?;
        let what = if cfg.what.trim().is_empty() {
            "overlay"
        } else {
            cfg.what.trim()
        };
        let has_explicit_dirs = options_vec
            .iter()
            .any(|o| o.starts_with("upperdir=") || o.starts_with("workdir="));
        if has_explicit_dirs {
            debug_log!(logger, "hook mounting overlay onto {}", target_str);
            return mount_with_fs_autoload(
                Some(what),
                &target_str,
                Some("overlay"),
                flags,
                data.as_deref(),
                loader,
                logger,
            );
        }

        let mut tmpfs_opts = Vec::new();
        let mut overlay_opts = Vec::new();
        for item in data
            .as_deref()
            .unwrap_or("")
            .split(',')
            .filter(|s| !s.is_empty())
        {
            if item.starts_with("size=") || item.starts_with("mode=") {
                tmpfs_opts.push(item.to_string());
            } else {
                overlay_opts.push(item.to_string());
            }
        }
        let tmpfs_data = if tmpfs_opts.is_empty() {
            "mode=0755,size=64m".to_string()
        } else {
            tmpfs_opts.join(",")
        };
        let backing_dir = format!("/run/.rooster-overlay/{idx}");
        stdfs::create_dir_all(&backing_dir)?;
        syscall::mount(
            Some("tmpfs"),
            &backing_dir,
            Some("tmpfs"),
            0,
            Some(&tmpfs_data),
        )?;
        let upper_dir = format!("{backing_dir}/upper");
        let work_dir = format!("{backing_dir}/work");
        stdfs::create_dir_all(&upper_dir)?;
        stdfs::create_dir_all(&work_dir)?;

        let mut overlay_data_parts = Vec::new();
        if !overlay_opts.iter().any(|o| o.starts_with("lowerdir=")) {
            overlay_data_parts.push(format!("lowerdir={target_str}"));
        }
        overlay_data_parts.push(format!("upperdir={upper_dir}"));
        overlay_data_parts.push(format!("workdir={work_dir}"));
        overlay_data_parts.extend(overlay_opts);
        let overlay_data = overlay_data_parts.join(",");

        debug_log!(
            logger,
            "hook mounting overlay onto {} (backing={}, opts={})",
            target_str,
            backing_dir,
            overlay_data
        );
        return mount_with_fs_autoload(
            Some(what),
            &target_str,
            Some("overlay"),
            flags,
            Some(&overlay_data),
            loader,
            logger,
        );
    }

    create_dir_all_with_mode(&target_path, dir_mode)?;
    let what = cfg.what.trim();
    debug_log!(
        logger,
        "hook mounting {} ({:?}) onto {}",
        what,
        fstype,
        target_str
    );
    mount_with_fs_autoload(
        Some(what),
        &target_str,
        fstype,
        flags,
        data.as_deref(),
        loader,
        logger,
    )
}

fn run_exec_hook(
    cfg: &ExecHookConfig,
    newroot: &Path,
    init_path: &str,
    logger: &Logger,
) -> io::Result<()> {
    if let Some(ref wm) = cfg.when_mounted
        && !is_newroot_mountpoint(newroot, wm)?
    {
        debug_log!(
            logger,
            "skipping exec hook '{}': {} is not mounted",
            cfg.program,
            wm
        );
        return Ok(());
    }

    for req in &cfg.require_files {
        let req_path = resolve_newroot_target(newroot, req)?;
        if stdfs::symlink_metadata(&req_path).is_err() {
            debug_log!(
                logger,
                "skipping exec hook '{}': required file {} missing",
                cfg.program,
                req_path.display()
            );
            return Ok(());
        }
    }

    if cfg.skip_if_missing {
        let check_path = if cfg.chroot {
            resolve_newroot_target(newroot, &cfg.program)?
        } else {
            PathBuf::from(&cfg.program)
        };
        if stdfs::symlink_metadata(&check_path).is_err() {
            debug_log!(
                logger,
                "skipping exec hook '{}': program {} missing",
                cfg.program,
                check_path.display()
            );
            return Ok(());
        }
    }

    let created_marker = if let Some(ref marker) = cfg.marker_file {
        let marker_path = resolve_newroot_target(newroot, marker)?;
        if stdfs::symlink_metadata(&marker_path).is_ok() {
            debug_log!(
                logger,
                "skipping exec hook '{}': marker {} already exists",
                cfg.program,
                marker_path.display()
            );
            return Ok(());
        }
        if let Some(parent) = marker_path.parent() {
            stdfs::create_dir_all(parent)?;
        }
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&marker_path)?;
        Some(marker_path)
    } else {
        None
    };

    let exec_result = (|| -> io::Result<()> {
        if cfg.chroot {
            debug_log!(
                logger,
                "running chroot exec hook {} {:?} in {}",
                cfg.program,
                cfg.args,
                newroot.display()
            );
            let c_newroot =
                std::ffi::CString::new(newroot.to_string_lossy().as_bytes()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in newroot")
                })?;
            let mut cmd = std::process::Command::new(&cfg.program);
            cmd.args(&cfg.args)
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
            // Safety: chroot + chdir("/") use pre-allocated C string and async-signal-safe syscalls.
            unsafe {
                cmd.pre_exec(move || {
                    if libc::chroot(c_newroot.as_ptr()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::chdir(c"/".as_ptr()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let status = cmd.status().map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("failed to execute chroot hook '{}': {e}", cfg.program),
                )
            })?;
            if !status.success() {
                return Err(io::Error::other(format!(
                    "chroot hook '{}' exited with {status}",
                    cfg.program
                )));
            }
            Ok(())
        } else {
            let newroot_str = newroot.to_string_lossy();
            debug_log!(
                logger,
                "running exec hook {} {:?} on {}",
                cfg.program,
                cfg.args,
                newroot.display()
            );
            let mut cmd = std::process::Command::new(&cfg.program);
            if cfg.args.is_empty() {
                cmd.arg(newroot);
            } else {
                cmd.args(&cfg.args);
            }
            let status = cmd
                .env("ROOSTER_NEWROOT", newroot_str.as_ref())
                .env("NEWROOT", newroot_str.as_ref())
                .env("SYSROOT", newroot_str.as_ref())
                .env("ROOSTER_INIT", init_path)
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .status()
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("failed to execute hook '{}': {e}", cfg.program),
                    )
                })?;
            if !status.success() {
                return Err(io::Error::other(format!(
                    "exec hook '{}' exited with {status}",
                    cfg.program
                )));
            }
            Ok(())
        }
    })();

    if let Err(e) = exec_result {
        if let Some(marker_path) = created_marker {
            let _ = stdfs::remove_file(marker_path);
        }
        if cfg.ignore_errors {
            debug_log!(logger, "ignoring failed exec hook '{}': {e}", cfg.program);
            return Ok(());
        }
        return Err(e);
    }

    Ok(())
}

fn run_pre_switch_root_hooks(
    hooks: &[InitHook],
    newroot: &Path,
    init_path: &str,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) -> io::Result<()> {
    if hooks.is_empty() {
        return Ok(());
    }
    let newroot_str = newroot.to_string_lossy();
    let uuid_source = Path::new("/proc/sys/kernel/random/uuid");
    for (idx, hook) in hooks.iter().enumerate() {
        match hook {
            InitHook::Path(path) => {
                let t_hook = logger.timer_start();
                debug_log!(
                    logger,
                    "running pre-switch_root hook {} {}",
                    path,
                    newroot.display()
                );
                let status = std::process::Command::new(path)
                    .arg(newroot)
                    .env("ROOSTER_NEWROOT", newroot_str.as_ref())
                    .env("NEWROOT", newroot_str.as_ref())
                    .env("SYSROOT", newroot_str.as_ref())
                    .env("ROOSTER_INIT", init_path)
                    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                    .status()
                    .map_err(|e| {
                        io::Error::new(
                            e.kind(),
                            format!("failed to execute pre-switch_root hook '{path}': {e}"),
                        )
                    })?;
                if !status.success() {
                    return Err(io::Error::other(format!(
                        "pre-switch_root hook '{path}' exited with {status}"
                    )));
                }
                logger.log_timing(&format!("hook.{path}"), t_hook);
            }
            InitHook::Structured(spec) => {
                let hook_label = spec
                    .name
                    .as_deref()
                    .unwrap_or_else(|| spec.action.default_name());
                let t_hook = logger.timer_start();
                debug_log!(logger, "running built-in hook '{hook_label}'");
                match &spec.action {
                    HookActionSpec::Tmpfiles(cfg) => {
                        run_tmpfiles_hook(cfg, newroot, uuid_source, logger)?
                    }
                    HookActionSpec::Mount(cfg) => {
                        run_mount_hook(idx, cfg, newroot, loader, logger)?
                    }
                    HookActionSpec::Exec(cfg) => run_exec_hook(cfg, newroot, init_path, logger)?,
                }
                logger.log_timing(&format!("hook.{hook_label}"), t_hook);
            }
        }
    }
    Ok(())
}

#[cfg(feature = "luks2")]
fn load_dm_crypt_modules(cipher: &str, loader: &mut ModuleLoader<KernelBackend>, logger: &Logger) {
    for mod_name in ["dm_mod", "dm_crypt"] {
        if let Err(e) = loader.load_module(mod_name, Some(logger)) {
            debug_log!(
                logger,
                "module '{mod_name}' not loaded (may be built-in): {e}"
            );
        }
    }

    for tok in cipher.split(['-', ':']).filter(|s| !s.is_empty()) {
        loader.load_by_modalias(&format!("crypto-{tok}"), Some(logger));
    }

    loader.load_by_modalias("crypto-skcipher", Some(logger));
    loader.load_by_modalias("crypto-cryptd", Some(logger));
    if cipher.contains("xts") {
        loader.load_by_modalias("crypto-gf128mul", Some(logger));
    }
}

#[cfg(any(feature = "luks2", feature = "verity", feature = "lvm"))]
fn wait_for_dm_control() -> io::Result<()> {
    let ctrl_path = Path::new("/dev/mapper/control");
    let ctrl_deadline = Instant::now() + Duration::from_secs(2);
    let mut backoff_ms = 2u64;
    while !ctrl_path.exists() {
        let now = Instant::now();
        if now >= ctrl_deadline {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "/dev/mapper/control not found (is dm-mod loaded or built in?)",
            ));
        }
        let sleep_dur = Duration::from_millis(backoff_ms).min(ctrl_deadline - now);
        thread::sleep(sleep_dur);
        backoff_ms = (backoff_ms * 2).min(50);
    }
    Ok(())
}

#[cfg(feature = "verity")]
fn load_dm_verity_modules(
    algorithm: &str,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) {
    for mod_name in ["dm_mod", "dm_verity", "dm_bufio"] {
        if let Err(e) = loader.load_module(mod_name, Some(logger)) {
            debug_log!(
                logger,
                "module '{mod_name}' not loaded (may be built-in): {e}"
            );
        }
    }

    loader.load_by_modalias(&format!("crypto-{algorithm}"), Some(logger));
}

#[cfg(any(feature = "luks2", feature = "ssh"))]
const MAX_AUX_FILE_BYTES: usize = 16 * 1024 * 1024;

#[cfg(any(feature = "luks2", feature = "ssh"))]
fn read_file_slice(
    path: &Path,
    offset: u64,
    size: Option<usize>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut f = stdfs::File::open(path)?;
    if offset > 0 {
        f.seek(SeekFrom::Start(offset))?;
    }
    let max_read = size.unwrap_or(MAX_AUX_FILE_BYTES).min(MAX_AUX_FILE_BYTES);
    let mut out = Zeroizing::new(Vec::new());
    let mut limited = f.take(max_read as u64);
    limited.read_to_end(&mut out)?;
    if let Some(req_size) = size
        && out.len() < req_size
    {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!(
                "short read from {} (expected {} bytes, got {})",
                path.display(),
                req_size,
                out.len()
            ),
        ));
    }
    if out.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("empty file/slice at {}", path.display()),
        ));
    }
    Ok(out)
}

#[cfg(any(feature = "luks2", feature = "ssh"))]
#[allow(clippy::too_many_arguments)]
fn read_from_device_file(
    dev_spec: &RootSpec,
    fstype_override: Option<&str>,
    rel_path: &str,
    offset: u64,
    size: Option<usize>,
    mount_tag: &str,
    probe_opts: ProbeOpts,
    params: &BootParams,
    config: &InitConfig,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let probe = discover_block_device(
        dev_spec, probe_opts, params, config, loader, listener, timeout, logger,
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out waiting for auxiliary device ({dev_spec:?})"),
        )
    })?;

    let mnt_dir = PathBuf::from(format!("/run/rooster/aux-{mount_tag}"));
    stdfs::create_dir_all(&mnt_dir)?;
    let mnt_str = mnt_dir.to_string_lossy().into_owned();
    let dev_str = probe.dev_path.to_string_lossy().into_owned();
    let flags =
        (libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC) as libc::c_ulong;

    let mut candidates: Vec<&str> = Vec::new();
    if let Some(fs) = fstype_override {
        candidates.push(fs);
    } else if let Some(ref info) = probe.fs {
        candidates.push(info.fs_type);
    } else {
        candidates.extend(["vfat", "ext4", "ext2", "xfs", "btrfs"]);
    }

    let mut mounted = false;
    let mut last_err = None;
    for fs_cand in candidates {
        let mut res = syscall::mount(Some(&dev_str), &mnt_str, Some(fs_cand), flags, None);
        if matches!(&res, Err(e) if e.raw_os_error() == Some(libc::ENODEV)) {
            let _ = loader.load_module(fs_cand, Some(logger));
            loader.load_by_modalias(&format!("fs-{fs_cand}"), Some(logger));
            if fs_cand == "vfat" {
                for nls in ["nls_cp437", "nls_iso8859_1"] {
                    let _ = loader.load_module(nls, Some(logger));
                }
            }
            res = syscall::mount(Some(&dev_str), &mnt_str, Some(fs_cand), flags, None);
        }
        if fs_cand == "vfat" && matches!(&res, Err(e) if e.raw_os_error() == Some(libc::EINVAL)) {
            for nls in ["nls_cp437", "nls_iso8859_1"] {
                let _ = loader.load_module(nls, Some(logger));
            }
            res = syscall::mount(Some(&dev_str), &mnt_str, Some(fs_cand), flags, None);
            if matches!(&res, Err(e) if e.raw_os_error() == Some(libc::EINVAL)) {
                for nls in ["nls_ascii", "nls_utf8"] {
                    let _ = loader.load_module(nls, Some(logger));
                }
                res = syscall::mount(Some(&dev_str), &mnt_str, Some(fs_cand), flags, None);
            }
        }
        match res {
            Ok(()) => {
                mounted = true;
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }

    if !mounted {
        let _ = stdfs::remove_dir(&mnt_dir);
        return Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "failed to mount {} for {rel_path}",
                    probe.dev_path.display()
                ),
            )
        }));
    }

    let file_path = mnt_dir.join(rel_path.trim_start_matches('/'));
    let read_res = read_file_slice(&file_path, offset, size);
    let _ = syscall::umount2(&mnt_str, 0);
    let _ = stdfs::remove_dir(&mnt_dir);
    read_res
}

#[cfg(feature = "luks2")]
#[allow(clippy::too_many_arguments)]
fn resolve_luks_header_path(
    mapping: &LuksMapping,
    data_dev_path: &Path,
    vol_idx: usize,
    probe_opts: ProbeOpts,
    params: &BootParams,
    config: &InitConfig,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<(PathBuf, Option<PathBuf>)> {
    let Some(ref hdr_src) = mapping.header else {
        return Ok((data_dev_path.to_path_buf(), None));
    };

    match hdr_src {
        LuksHeaderSource::PathOrDevice(RootSpec::Path(p)) if !p.starts_with("/dev/") => {
            let path = PathBuf::from(p);
            if !path.exists() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "detached LUKS header not found in initramfs: {}",
                        path.display()
                    ),
                ));
            }
            Ok((path, None))
        }
        LuksHeaderSource::PathOrDevice(spec) => {
            let hdr_probe = discover_block_device(
                spec, probe_opts, params, config, loader, listener, timeout, logger,
            )
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out waiting for detached LUKS header device ({spec:?})"),
                )
            })?;
            Ok((hdr_probe.dev_path, None))
        }
        LuksHeaderSource::DeviceFile {
            device,
            fstype,
            path,
        } => {
            let data = read_from_device_file(
                device,
                fstype.as_deref(),
                path,
                0,
                None,
                &format!("hdr-{vol_idx}"),
                probe_opts,
                params,
                config,
                loader,
                listener,
                timeout,
                logger,
            )?;
            stdfs::create_dir_all("/run/rooster")?;
            let tmp_path = PathBuf::from(format!("/run/rooster/luks-header-{vol_idx}"));
            let mut tmp = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)?;
            tmp.write_all(&data)?;
            tmp.sync_all()?;
            Ok((tmp_path.clone(), Some(tmp_path)))
        }
    }
}

#[cfg(feature = "luks2")]
#[allow(clippy::too_many_arguments)]
fn preload_luks_keyfiles(
    mapping: &LuksMapping,
    vol_idx: usize,
    probe_opts: ProbeOpts,
    params: &BootParams,
    config: &InitConfig,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> Vec<Zeroizing<Vec<u8>>> {
    let mut loaded = Vec::new();
    for (kf_idx, kf) in mapping.keyfiles.iter().enumerate() {
        let res = match &kf.source {
            KeyfileSource::Initramfs { path } => {
                read_file_slice(Path::new(path), kf.offset, kf.size)
            }
            KeyfileSource::RawDevice { device } => {
                match discover_block_device(
                    device, probe_opts, params, config, loader, listener, timeout, logger,
                ) {
                    Some(dev_probe) => read_file_slice(&dev_probe.dev_path, kf.offset, kf.size),
                    None => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("timed out waiting for raw keyfile device ({device:?})"),
                    )),
                }
            }
            KeyfileSource::DeviceFile {
                device,
                fstype,
                path,
            } => read_from_device_file(
                device,
                fstype.as_deref(),
                path,
                kf.offset,
                kf.size,
                &format!("kf-{vol_idx}-{kf_idx}"),
                probe_opts,
                params,
                config,
                loader,
                listener,
                timeout,
                logger,
            ),
        };
        match res {
            Ok(bytes) => {
                debug_log!(
                    logger,
                    "loaded keyfile #{} ({} bytes) for {}",
                    kf_idx + 1,
                    bytes.len(),
                    mapping.name
                );
                loaded.push(bytes);
            }
            Err(e) => {
                logger.warn(&format!(
                    "failed to load keyfile #{} for {}: {e}",
                    kf_idx + 1,
                    mapping.name
                ));
            }
        }
    }
    loaded
}

#[cfg(feature = "luks2")]
struct WipeHandleGuard(Vec<thread::JoinHandle<()>>);

#[cfg(feature = "luks2")]
impl WipeHandleGuard {
    fn join_all(&mut self) {
        for handle in self.0.drain(..) {
            let _ = handle.join();
        }
    }
}

#[cfg(feature = "luks2")]
impl Drop for WipeHandleGuard {
    fn drop(&mut self) {
        self.join_all();
    }
}

#[cfg(feature = "luks2")]
fn probe_unlocked_luks_for_storage(
    mappers: &[PathBuf],
    params: &BootParams,
    cache: &mut StorageScanCache,
) {
    #[cfg(not(any(feature = "lvm", feature = "mdraid")))]
    let _ = (mappers, params, cache);

    #[cfg(any(feature = "lvm", feature = "mdraid"))]
    for path in mappers {
        let Ok(mut file) = stdfs::File::open(path) else {
            continue;
        };
        #[cfg(feature = "lvm")]
        if params.lvm_enabled
            && !cache.saw_lvm_member
            && let Ok(Some(_)) = lvm::parse_pv_label(&mut file)
        {
            cache.saw_lvm_member = true;
        }
        #[cfg(feature = "mdraid")]
        if params.md_enabled
            && !cache.saw_md_member
            && let Ok(dev_size) = file.seek(SeekFrom::End(0))
            && let Ok(Some(_)) = mdraid::parse_md_superblock_1(&mut file, dev_size)
        {
            cache.saw_md_member = true;
        }
    }
}

fn preload_post_unlock_modules(
    config: &InitConfig,
    has_verity: bool,
    has_luks: bool,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) {
    #[cfg(not(feature = "luks2"))]
    let _ = has_luks;
    #[cfg(not(feature = "verity"))]
    let _ = has_verity;

    for m in &config.mounts {
        if let Some(ref fs) = m.fstype {
            let fs = fs.trim();
            if !fs.is_empty() && fs != "auto" {
                loader.preload_module_async(fs, Some(logger));
            }
        }
    }
    #[cfg(feature = "luks2")]
    if has_luks {
        loader.preload_module_async("dm_mod", Some(logger));
        loader.preload_module_async("dm_crypt", Some(logger));
    }
    #[cfg(feature = "verity")]
    if has_verity {
        loader.preload_module_async("dm_mod", Some(logger));
        loader.preload_module_async("dm_verity", Some(logger));
    }
}

#[cfg(feature = "luks2")]
#[allow(clippy::too_many_arguments)]
fn unlock_luks_mappings(
    mappings: &[LuksMapping],
    probe_opts: ProbeOpts,
    params: &BootParams,
    config: &InitConfig,
    enable_tpm2: bool,
    enable_fido2: bool,
    enable_clevis: bool,
    network_available: bool,
    #[cfg(feature = "ssh")] ssh_server: Option<&SshUnlockServer>,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
    wipe_handles: &mut Vec<thread::JoinHandle<()>>,
) -> io::Result<Vec<PathBuf>> {
    let mut unlocked_mappers = Vec::with_capacity(mappings.len());
    for (vol_idx, mapping) in mappings.iter().enumerate() {
        logger.info(&format!(
            "waiting for encrypted device {:?} -> {}",
            mapping.device, mapping.name
        ));
        let t_discover = logger.timer_start();
        let probe = discover_block_device(
            &mapping.device,
            probe_opts,
            params,
            config,
            loader,
            listener,
            timeout,
            logger,
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for LUKS device ({:?})", mapping.device),
            )
        })?;
        logger.log_timing(
            &format!("luks.{}.discover_device", mapping.name),
            t_discover,
        );

        let maj_min = probe.major_minor.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "missing major:minor for LUKS backing device {}",
                    probe.dev_path.display()
                ),
            )
        })?;

        let t_hdr = logger.timer_start();
        let (header_path, temp_header) = resolve_luks_header_path(
            mapping,
            &probe.dev_path,
            vol_idx,
            probe_opts,
            params,
            config,
            loader,
            listener,
            timeout,
            logger,
        )?;

        let parse_res = (|| -> io::Result<luks2::LuksHeader> {
            let mut hdr_file = stdfs::File::open(&header_path)?;
            luks2::parse_luks_header(&mut hdr_file)
        })();
        let header = match parse_res {
            Ok(h) => h,
            Err(e) => {
                if let Some(ref tmp) = temp_header {
                    let _ = stdfs::remove_file(tmp);
                }
                return Err(e);
            }
        };
        logger.log_timing(&format!("luks.{}.parse_header", mapping.name), t_hdr);
        debug_log!(
            logger,
            "LUKS{} header on {}: uuid={} label={:?}",
            header.version(),
            header_path.display(),
            header.uuid(),
            header.label()
        );

        let preloaded_keyfiles = preload_luks_keyfiles(
            mapping, vol_idx, probe_opts, params, config, loader, listener, timeout, logger,
        );

        let t_coord = logger.timer_start();
        let unlocked_res = prompt::coordinate_luks_unlock(
            &probe.dev_path,
            &header_path,
            &header,
            mapping,
            vol_idx,
            &preloaded_keyfiles,
            enable_tpm2,
            enable_fido2,
            enable_clevis,
            network_available,
            #[cfg(feature = "ssh")]
            ssh_server,
            loader,
            logger,
            wipe_handles,
        );
        logger.log_timing(&format!("luks.{}.coordinate_unlock", mapping.name), t_coord);
        if let Some(ref tmp) = temp_header {
            let _ = stdfs::remove_file(tmp);
        }
        let unlocked = unlocked_res?;

        let vol = unlocked.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "failed to unlock LUKS{} volume {}",
                    header.version(),
                    mapping.name
                ),
            )
        })?;

        let t_dm_mods = logger.timer_start();
        load_dm_crypt_modules(&vol.cipher, loader, logger);
        logger.log_timing(
            &format!("luks.{}.load_dm_crypt_modules", mapping.name),
            t_dm_mods,
        );
        let t_dm_ctrl = logger.timer_start();
        wait_for_dm_control()?;
        logger.log_timing(&format!("luks.{}.wait_dm_control", mapping.name), t_dm_ctrl);

        let t_dm_act = logger.timer_start();
        let mapper_path = dm::activate_crypt_device(mapping, &probe.dev_path, maj_min, &vol)?;
        logger.log_timing(
            &format!("luks.{}.activate_dm_crypt", mapping.name),
            t_dm_act,
        );
        logger.info(&format!(
            "unlocked LUKS{} volume {} -> {}",
            vol.luks_version,
            probe.dev_path.display(),
            mapper_path.display()
        ));
        unlocked_mappers.push(mapper_path);
    }
    Ok(unlocked_mappers)
}

#[cfg(feature = "ssh")]
fn resolve_effective_ssh(
    params: &BootParams,
    config: &InitConfig,
    has_unlock_targets: bool,
) -> Option<(u16, Vec<String>, Option<String>)> {
    let enabled = params.ssh_enabled.unwrap_or(config.ssh.enable);
    if !enabled || !has_unlock_targets {
        return None;
    }
    let port = params.ssh_port.unwrap_or(config.ssh.port);
    let mut auth_sources = config.ssh.effective_authorized_keys_sources();
    for spec in &params.ssh_authorized_keys {
        let trimmed = spec.trim();
        if !trimmed.is_empty() && !auth_sources.iter().any(|existing| existing == trimmed) {
            auth_sources.push(trimmed.to_string());
        }
    }
    if auth_sources.is_empty() {
        auth_sources.push("/etc/rooster/authorized_keys".to_string());
    }
    Some((port, auth_sources, config.ssh.host_key.clone()))
}

#[cfg(feature = "net")]
fn resolve_effective_network(
    params: &BootParams,
    config: &InitConfig,
    net_consumer_active: bool,
) -> Option<IpConfig> {
    if !net_consumer_active {
        return None;
    }

    if let Some(ref ip) = params.ip {
        return match ip {
            IpConfig::Off => None,
            other => Some(other.clone()),
        };
    }

    if !config.network.dhcp
        && let Some(ref static_ip) = config.network.static_ip
        && let Some((address, prefix_len)) = parse_ipv4_cidr(static_ip)
    {
        let gateway = config.network.gateway.as_deref().and_then(parse_ipv4);
        return Some(IpConfig::Static {
            address,
            prefix_len,
            gateway,
            dns: None,
            hostname: None,
            interface: config.network.interface.clone(),
        });
    }

    Some(IpConfig::Dhcp {
        interface: config.network.interface.clone(),
    })
}

#[cfg(feature = "net")]
fn bring_up_network_logged(
    ip_cfg: &IpConfig,
    net_timeout_secs: u64,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    logger: &Logger,
) -> Option<net::ConfiguredNetwork> {
    let t_net = logger.timer_start();
    let _ = listener.ensure_started_with_buses(loader.alias_bus_prefixes());
    let net_timeout = Duration::from_secs(net_timeout_secs.max(1));
    let net_res = match net::bring_up_network(ip_cfg, loader, listener, net_timeout, logger) {
        Ok(net) => Some(net),
        Err(e) => {
            logger.warn(&format!("early network bring-up failed: {e}"));
            None
        }
    };
    logger.log_timing("init.network_bringup", t_net);
    net_res
}

#[cfg(feature = "ssh")]
#[allow(clippy::too_many_arguments)]
fn start_ssh_unlock_server(
    port: u16,
    auth_keys_sources: &[String],
    host_key_path: Option<&str>,
    debug: bool,
    probe_opts: ProbeOpts,
    params: &BootParams,
    config: &InitConfig,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> Option<SshUnlockServer> {
    let t_auth = logger.timer_start();
    let mut authorized_keys = Vec::new();
    for (idx, source_spec) in auth_keys_sources.iter().enumerate() {
        let Some(parsed_src) = parse_ssh_authorized_keys_spec(source_spec) else {
            logger.warn(&format!(
                "SSH unlock: ignoring invalid authorized_keys source '{source_spec}'"
            ));
            continue;
        };
        let auth_raw = match parsed_src {
            SshAuthorizedKeysSource::Initramfs { path } => match stdfs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    logger.warn(&format!(
                        "SSH unlock: failed to read authorized_keys {path}: {e}"
                    ));
                    continue;
                }
            },
            SshAuthorizedKeysSource::DeviceFile {
                device,
                fstype,
                path,
            } => {
                match read_from_device_file(
                    &device,
                    fstype.as_deref(),
                    &path,
                    0,
                    None,
                    &format!("ssh-ak-{idx}"),
                    probe_opts,
                    params,
                    config,
                    loader,
                    listener,
                    timeout,
                    logger,
                ) {
                    Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                    Err(e) => {
                        logger.warn(&format!(
                            "SSH unlock: failed to read authorized_keys from {source_spec}: {e}"
                        ));
                        continue;
                    }
                }
            }
        };

        let keys = parse_authorized_keys(&auth_raw);
        if keys.is_empty() {
            logger.warn(&format!("SSH unlock: no valid keys found in {source_spec}"));
        } else {
            debug_log!(
                logger,
                "SSH unlock: loaded {} authorized key(s) from {}",
                keys.len(),
                source_spec
            );
            authorized_keys.extend(keys);
        }
    }

    logger.log_timing("ssh.load_authorized_keys", t_auth);
    if authorized_keys.is_empty() {
        logger.warn("SSH unlock enabled but no valid authorized_keys loaded from any source");
        return None;
    }

    let t_hk = logger.timer_start();
    let host_key = if let Some(hk_path) = host_key_path {
        match stdfs::read_to_string(hk_path).and_then(|pem| parse_openssh_private_key(&pem)) {
            Ok(hk) => hk,
            Err(e) => {
                logger.warn(&format!(
                    "failed to load SSH host key {hk_path} ({e}); generating ephemeral ECDSA P-384 host key"
                ));
                HostKey::generate_ephemeral_ecdsa_p384().ok()?
            }
        }
    } else {
        HostKey::generate_ephemeral_ecdsa_p384().ok()?
    };
    logger.log_timing("ssh.load_or_gen_host_key", t_hk);

    let t_bind = logger.timer_start();
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
    let srv = match SshUnlockServer::start(
        bind_addr,
        authorized_keys,
        host_key,
        Logger::with_start(debug, logger.boot_start()),
    ) {
        Ok(srv) => Some(srv),
        Err(e) => {
            logger.warn(&format!(
                "failed to start SSH unlock server on port {port}: {e}"
            ));
            None
        }
    };
    logger.log_timing("ssh.bind_listen", t_bind);
    srv
}

#[cfg(feature = "verity")]
fn verify_mounted_init(init_path: &str) -> io::Result<()> {
    let rel = init_path.trim_start_matches('/');
    let mut candidate = Path::new("/newroot").join(rel);

    if let Ok(meta) = stdfs::symlink_metadata(&candidate)
        && meta.file_type().is_symlink()
        && let Ok(target) = stdfs::read_link(&candidate)
        && target.is_absolute()
    {
        let target_rel = target.to_string_lossy().trim_start_matches('/').to_string();
        candidate = Path::new("/newroot").join(target_rel);
    }

    let mut file = stdfs::File::open(&candidate).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to open init {} inside mounted root: {e}",
                candidate.display()
            ),
        )
    })?;
    let mut buf = [0u8; 4096];
    let n = file.read(&mut buf)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("init {} is empty", candidate.display()),
        ));
    }
    Ok(())
}

#[cfg(feature = "verity")]
fn write_runtime_marker(verity_dev: &Path) {
    if stdfs::create_dir_all("/run/rooster").is_err() {
        return;
    }
    let _ = stdfs::write("/run/rooster/verity", format!("{}\n", verity_dev.display()));
}

#[cfg(feature = "verity")]
fn merge_verity_options(config_opts: &[String], cmdline_opts: &[String]) -> Vec<String> {
    let mut merged = Vec::new();
    for opt in config_opts.iter().chain(cmdline_opts.iter()) {
        if !merged.iter().any(|existing| existing == opt) {
            merged.push(opt.clone());
        }
    }
    merged
}

#[cfg(feature = "verity")]
#[allow(clippy::too_many_arguments)]
fn activate_verity_and_mount(
    verity_name: &str,
    data_spec: &RootSpec,
    hash_spec: &RootSpec,
    root_hash_raw: &str,
    root_hash_sig: Option<&verity::VerityRootHashSig>,
    hash_offset: u64,
    verity_options: &[String],
    probe_opts: ProbeOpts,
    params: &BootParams,
    config: &InitConfig,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<(PathBuf, libc::c_ulong)> {
    let t_vdev = logger.timer_start();
    let data_probe = discover_block_device(
        data_spec, probe_opts, params, config, loader, listener, timeout, logger,
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out waiting for dm-verity data device ({data_spec:?})"),
        )
    })?;
    let data_maj_min = data_probe.major_minor.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "missing major:minor for dm-verity data device {}",
                data_probe.dev_path.display()
            ),
        )
    })?;

    let hash_probe = if hash_spec == data_spec {
        data_probe.clone()
    } else {
        discover_block_device(
            hash_spec, probe_opts, params, config, loader, listener, timeout, logger,
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for dm-verity hash device ({hash_spec:?})"),
            )
        })?
    };
    let hash_maj_min = hash_probe.major_minor.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "missing major:minor for dm-verity hash device {}",
                hash_probe.dev_path.display()
            ),
        )
    })?;
    logger.log_timing("verity.discover_devices", t_vdev);

    let mut hash_file = stdfs::File::open(&hash_probe.dev_path)?;
    let sb = verity::parse_verity_superblock(&mut hash_file, hash_offset)?;
    let root_hash = verity::normalize_root_hash(root_hash_raw)?;
    let hash_start_block = verity::compute_hash_start_block(hash_offset, sb.hash_block_size)?;

    debug_log!(
        logger,
        "dm-verity superblock on {}: alg={} data_bs={} hash_bs={} data_blocks={} hash_start={}",
        hash_probe.dev_path.display(),
        sb.algorithm,
        sb.data_block_size,
        sb.hash_block_size,
        sb.data_blocks,
        hash_start_block
    );

    let t_vmods = logger.timer_start();
    load_dm_verity_modules(&sb.algorithm, loader, logger);
    wait_for_dm_control()?;
    logger.log_timing("verity.load_modules", t_vmods);

    let t_vdm = logger.timer_start();
    let (key_desc, added_key_id) = if let Some(sig) = root_hash_sig {
        let (desc, key_id) = verity::load_verity_sig_key(verity_name, sig)?;
        debug_log!(
            logger,
            "prepared dm-verity root hash signature key '{desc}' (temporary_id={key_id:?})"
        );
        (Some(desc), key_id)
    } else {
        (None, None)
    };

    let activate_res = dm::activate_verity_device(
        verity_name,
        data_maj_min,
        hash_maj_min,
        &sb,
        hash_start_block,
        &root_hash,
        verity_options,
        key_desc.as_deref(),
    );

    if let Some(key_id) = added_key_id {
        let _ = syscall::keyctl_unlink(key_id, syscall::KEY_SPEC_THREAD_KEYRING);
    }

    let (mapper_path, dm_node_name) = activate_res?;
    logger.log_timing("verity.activate_dm", t_vdm);

    logger.info(&format!(
        "activated dm-verity device {} (data={}, hash={})",
        mapper_path.display(),
        data_probe.dev_path.display(),
        hash_probe.dev_path.display()
    ));

    let mount_res = (|| -> io::Result<libc::c_ulong> {
        let t_vmount = logger.timer_start();
        let mut verity_probe = probe_block_device(&dm_node_name).unwrap_or(DeviceProbe {
            dev_path: mapper_path.clone(),
            fs: None,
            part_uuid: None,
            part_label: None,
            part_type_guid: None,
            gpt_flags: 0,
            major_minor: None,
        });
        verity_probe.dev_path = mapper_path.clone();

        let flags = mount_root(&verity_probe, params, true, loader, logger)?;
        logger.log_timing("verity.probe_and_mount_root", t_vmount);

        let t_vinit = logger.timer_start();
        verify_mounted_init(&params.init)?;
        logger.log_timing("verity.verify_init", t_vinit);
        Ok(flags)
    })();

    let flags = match mount_res {
        Ok(flags) => flags,
        Err(e) => {
            let _ = syscall::umount2("/newroot", libc::MNT_DETACH);
            dm::remove_dm_device(verity_name);
            return Err(e);
        }
    };

    Ok((mapper_path, flags))
}

#[cfg(feature = "verity")]
struct GptAutoVerityTarget {
    data_spec: RootSpec,
    hash_spec: RootSpec,
    root_hash: String,
    sig: verity::VerityRootHashSig,
}

#[cfg(feature = "verity")]
#[allow(clippy::too_many_arguments)]
fn discover_gpt_auto_verity(
    root_probe: &DeviceProbe,
    probe_opts: ProbeOpts,
    params: &BootParams,
    config: &InitConfig,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<Option<GptAutoVerityTarget>> {
    let Some(root_part_uuid) = root_probe.part_uuid.as_deref() else {
        return Ok(None);
    };
    let (Some(verity_guid), Some(sig_guid)) = (
        blkid::native_gpt_root_verity_type_guid(),
        blkid::native_gpt_root_verity_sig_type_guid(),
    ) else {
        return Ok(None);
    };
    let Some(parent_disk) = root_probe
        .dev_path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(blkid::find_parent_disk_name)
    else {
        return Ok(None);
    };
    let parts = blkid::probe_disk_gpt_partitions(&parent_disk)?;
    let verities = verity::filter_auto_gpt_partitions(&parts, verity_guid);
    let sig_parts = verity::filter_auto_gpt_partitions(&parts, sig_guid);
    if verities.is_empty() || sig_parts.is_empty() {
        return Ok(None);
    }

    let mut sig_entries = Vec::new();
    let mut last_sig_err: Option<io::Error> = None;
    for sig_part in sig_parts {
        let spec = blkid::part_spec_for_sibling(&parent_disk, sig_part);
        let Some(sig_probe) = discover_block_device(
            &spec, probe_opts, params, config, loader, listener, timeout, logger,
        ) else {
            last_sig_err = Some(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "timed out waiting for GPT verity-sig partition {}",
                    sig_part.part_num
                ),
            ));
            continue;
        };
        match verity::read_verity_sig_partition(&sig_probe.dev_path) {
            Ok(data) => sig_entries.push((sig_part, data)),
            Err(e) => {
                logger.warn(&format!(
                    "failed to parse GPT verity-sig partition {}: {e}",
                    sig_probe.dev_path.display()
                ));
                last_sig_err = Some(e);
            }
        }
    }

    if sig_entries.is_empty() {
        return Err(last_sig_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to read GPT verity-sig partition",
            )
        }));
    }

    let Some((verity_part, sig_data)) =
        verity::select_gpt_auto_verity_triplet(root_part_uuid, &parts, verity_guid, &sig_entries)?
    else {
        return Ok(None);
    };

    let hash_spec = blkid::part_spec_for_sibling(&parent_disk, verity_part);
    logger.info(&format!(
        "discovered GPT verity + verity-sig partitions for {} (verity part={})",
        root_probe.dev_path.display(),
        verity_part.part_num
    ));

    Ok(Some(GptAutoVerityTarget {
        data_spec: RootSpec::Path(root_probe.dev_path.to_string_lossy().into_owned()),
        hash_spec,
        root_hash: sig_data.root_hash,
        sig: verity::VerityRootHashSig::Pkcs7(sig_data.signature),
    }))
}

#[cfg(feature = "verity")]
#[allow(clippy::too_many_arguments)]
fn mount_gpt_auto_verity_root(
    target: &GptAutoVerityTarget,
    params: &BootParams,
    config: &InitConfig,
    probe_opts: ProbeOpts,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<libc::c_ulong> {
    let verity_name = params.verity.name.as_deref().unwrap_or(&config.verity.name);
    let root_hash_sig_spec = params
        .verity
        .root_hash_sig
        .clone()
        .or_else(|| config.verity.root_hash_sig.clone());
    let sig = match root_hash_sig_spec.as_deref() {
        Some(spec) => verity::resolve_root_hash_sig(spec)?,
        None => target.sig.clone(),
    };
    let verity_options = merge_verity_options(&config.verity.options, &params.verity.options);
    let (mapper_path, flags) = activate_verity_and_mount(
        verity_name,
        &target.data_spec,
        &target.hash_spec,
        &target.root_hash,
        Some(&sig),
        0,
        &verity_options,
        probe_opts,
        params,
        config,
        loader,
        listener,
        timeout,
        logger,
    )?;

    write_runtime_marker(&mapper_path);
    Ok(flags)
}

#[cfg(feature = "verity")]
#[allow(clippy::too_many_arguments)]
fn mount_single_verity_root(
    root_hash: &str,
    params: &BootParams,
    config: &InitConfig,
    probe_opts: ProbeOpts,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<libc::c_ulong> {
    let verity_name = params.verity.name.as_deref().unwrap_or(&config.verity.name);
    let normalized_hash = verity::normalize_root_hash(root_hash)?;

    let mut data_spec = params
        .verity
        .data_device
        .clone()
        .or_else(|| {
            config
                .verity
                .data_device
                .as_deref()
                .and_then(parse_root_spec)
        })
        .or_else(|| {
            params.root.as_ref().and_then(|r| match r {
                RootSpec::Path(p) if p == &format!("/dev/mapper/{verity_name}") => None,
                RootSpec::GptAuto => None,
                other => Some(other.clone()),
            })
        });

    let hash_offset_opt = params.verity.hash_offset.or(config.verity.hash_offset);
    let mut hash_spec = params
        .verity
        .hash_device
        .clone()
        .or_else(|| {
            config
                .verity
                .hash_device
                .as_deref()
                .and_then(parse_root_spec)
        })
        .or_else(|| hash_offset_opt.and_then(|_| data_spec.clone()));

    if data_spec.is_none() && params.gpt_auto {
        if let (Some(root_guid), Some(verity_guid)) = (
            blkid::native_gpt_root_type_guid(),
            blkid::native_gpt_root_verity_type_guid(),
        ) && let Some(gpt_root) = discover_block_device(
            &RootSpec::GptAuto,
            probe_opts,
            params,
            config,
            loader,
            listener,
            timeout,
            logger,
        ) && let Some(parent_disk) = gpt_root
            .dev_path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(blkid::find_parent_disk_name)
            && let Ok(parts) = blkid::probe_disk_gpt_partitions(&parent_disk)
            && let Some((root_part, verity_part)) = verity::select_gpt_verity_pair_for_hash(
                &parts,
                root_guid,
                verity_guid,
                &normalized_hash,
            )
        {
            data_spec = Some(blkid::part_spec_for_sibling(&parent_disk, root_part));
            if hash_spec.is_none() && hash_offset_opt.is_none() {
                hash_spec = Some(blkid::part_spec_for_sibling(&parent_disk, verity_part));
            }
            logger.info(&format!(
                "discovered GPT verity data/hash partitions on {parent_disk} (data part={}, hash part={})",
                root_part.part_num, verity_part.part_num
            ));
        }
    } else if let Some(ref d_spec) = data_spec
        && hash_spec.is_none()
        && hash_offset_opt.is_none()
        && params.gpt_auto
        && let Some(verity_guid) = blkid::native_gpt_root_verity_type_guid()
        && let Some(d_probe) = discover_block_device(
            d_spec, probe_opts, params, config, loader, listener, timeout, logger,
        )
        && let Some(parent_disk) = d_probe
            .dev_path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(blkid::find_parent_disk_name)
        && let Ok(parts) = blkid::probe_disk_gpt_partitions(&parent_disk)
        && let Some(verity_part) =
            verity::select_gpt_verity_for_root(&parts, verity_guid, &normalized_hash)
    {
        hash_spec = Some(blkid::part_spec_for_sibling(&parent_disk, verity_part));
        logger.info(&format!(
            "discovered GPT verity hash partition on {parent_disk} (part={})",
            verity_part.part_num
        ));
    }

    if hash_spec.is_none() && hash_offset_opt.is_some() {
        hash_spec = data_spec.clone();
    }

    let data_spec = data_spec.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "dm-verity root hash provided without verity data device (pass systemd.verity_root_data= or root=)",
        )
    })?;

    let hash_spec = hash_spec.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "dm-verity requires a hash device (pass systemd.verity_root_hash= or hash-offset=)",
        )
    })?;

    let root_hash_sig_spec = params
        .verity
        .root_hash_sig
        .clone()
        .or_else(|| config.verity.root_hash_sig.clone());
    let explicit_sig = root_hash_sig_spec
        .as_deref()
        .map(verity::resolve_root_hash_sig)
        .transpose()?;
    let verity_options = merge_verity_options(&config.verity.options, &params.verity.options);
    let (mapper_path, flags) = activate_verity_and_mount(
        verity_name,
        &data_spec,
        &hash_spec,
        &normalized_hash,
        explicit_sig.as_ref(),
        hash_offset_opt.unwrap_or(0),
        &verity_options,
        probe_opts,
        params,
        config,
        loader,
        listener,
        timeout,
        logger,
    )?;

    write_runtime_marker(&mapper_path);
    Ok(flags)
}

fn trigger_hibernation_resume_to(
    maj_min: (u32, u32),
    offset: Option<u64>,
    sys_power_dir: &Path,
    logger: &Logger,
) -> io::Result<()> {
    if let Some(off) = offset {
        let offset_path = sys_power_dir.join("resume_offset");
        if offset_path.exists() {
            stdfs::write(&offset_path, format!("{off}"))?;
            debug_log!(
                logger,
                "wrote hibernation resume_offset={off} to {}",
                offset_path.display()
            );
        } else {
            logger.warn(&format!(
                "resume_offset={off} specified but {} does not exist",
                offset_path.display()
            ));
        }
    }

    let resume_path = sys_power_dir.join("resume");
    let dev_str = format!("{}:{}", maj_min.0, maj_min.1);
    logger.info(&format!(
        "attempting hibernation resume from {dev_str} via {}",
        resume_path.display()
    ));
    stdfs::write(&resume_path, dev_str)?;
    Ok(())
}

fn maybe_resume_from_hibernation(
    params: &BootParams,
    config: &InitConfig,
    probe_opts: ProbeOpts,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) {
    if params.noresume {
        logger.debug("hibernation resume disabled via noresume");
        return;
    }
    let Some(ref resume_spec) = params.resume else {
        return;
    };

    logger.info(&format!(
        "probing hibernation resume device ({resume_spec:?})"
    ));
    let resume_probe_opts = ProbeOpts {
        check_swap: true,
        ..probe_opts
    };
    let Some(probe) = discover_block_device(
        resume_spec,
        resume_probe_opts,
        params,
        config,
        loader,
        listener,
        timeout,
        logger,
    ) else {
        logger.warn(&format!(
            "hibernation resume device ({resume_spec:?}) not found; continuing normal boot"
        ));
        return;
    };

    let Some(maj_min) = probe.major_minor else {
        logger.warn(&format!(
            "hibernation resume device {} has no major:minor; continuing normal boot",
            probe.dev_path.display()
        ));
        return;
    };

    if let Err(e) = trigger_hibernation_resume_to(
        maj_min,
        params.resume_offset,
        Path::new("/sys/power"),
        logger,
    ) {
        logger.warn(&format!(
            "hibernation resume from {} ({}:{}) failed ({e}); continuing normal boot",
            probe.dev_path.display(),
            maj_min.0,
            maj_min.1
        ));
    }
}

fn run() -> io::Result<()> {
    let boot_start = Instant::now();
    fs::mount_virtual_filesystems()?;

    let config = read_init_config();
    let cmdline_str = stdfs::read_to_string("/proc/cmdline").unwrap_or_default();
    let params = parse_cmdline(&cmdline_str);

    let debug = config.debug || params.debug;
    let logger = Logger::with_start(debug, boot_start);
    logger.debug("rooster-init starting");
    logger.log_timing("init.setup", Some(boot_start));
    let features_str = compiled_features_str();
    debug_log!(
        &logger,
        "features: {}",
        if features_str.is_empty() {
            "none"
        } else {
            features_str
        }
    );
    debug_log!(&logger, "cmdline: {}", cmdline_str.trim());

    let probe_opts = ProbeOpts::for_boot(&params, &config);

    let mut loader = ModuleLoader::from_dir(
        PathBuf::from("/usr/lib/modules"),
        config.builtin_modules.clone(),
        params.blacklist.clone(),
        params.module_params.clone(),
        KernelBackend,
    );

    let listener = UeventListener::new_lazy();
    if !config.modules_force_load.is_empty() {
        let t_force = logger.timer_start();
        // Queue coldplug events while forced drivers initialize when the root
        // path is absent. Leave the listener lazy for already-present roots.
        if let Some(RootSpec::Path(path)) = &params.root
            && !Path::new(path).exists()
        {
            let _ = listener.ensure_started_with_buses(loader.alias_bus_prefixes());
        }
        loader.force_load(&config.modules_force_load, &logger);
        logger.log_timing("init.force_load_modules", t_force);
    }

    if let Some(ref fstype) = params.rootfstype {
        loader.preload_module_async(fstype, Some(&logger));
    }

    #[cfg(feature = "ssh")]
    if params.ssh_enabled.unwrap_or(config.ssh.enable) {
        let has_device_ak = config
            .ssh
            .effective_authorized_keys_sources()
            .iter()
            .chain(params.ssh_authorized_keys.iter())
            .any(|src| {
                matches!(
                    parse_ssh_authorized_keys_spec(src),
                    Some(SshAuthorizedKeysSource::DeviceFile { .. })
                )
            });
        if has_device_ak {
            let _ = listener.ensure_started_with_buses(loader.alias_bus_prefixes());
            loader.preload_module_async("vfat", Some(&logger));
            loader.preload_module_async("nls_cp437", Some(&logger));
            loader.preload_module_async("nls_iso8859_1", Some(&logger));
        }
    }

    if let Some(delay) = params.rootdelay
        && delay > 0
    {
        listener.ensure_started_with_buses(loader.alias_bus_prefixes())?;
        logger.info(&format!("sleeping rootdelay={delay}s"));
        thread::sleep(Duration::from_secs(delay));
    }

    let timeout = Duration::from_secs(config.mount_timeout_secs.max(1));

    let single_verity_hash = if params.verity.enabled != Some(false) {
        params
            .verity
            .root_hash
            .clone()
            .or_else(|| config.verity.root_hash.clone())
    } else {
        None
    };

    let gpt_auto_needed = single_verity_hash.is_none()
        && (matches!(params.root, Some(RootSpec::GptAuto))
            || (params.root.is_none() && params.gpt_auto));

    let gpt_auto_probe = if gpt_auto_needed {
        logger.info("probing GPT discoverable root partition");
        let t_gpt = logger.timer_start();
        let probe = discover_block_device(
            &RootSpec::GptAuto,
            probe_opts,
            &params,
            &config,
            &mut loader,
            &listener,
            timeout,
            &logger,
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for GPT autodiscovered root device (or pass root=)",
            )
        })?;
        logger.log_timing("init.gpt_auto_discover", t_gpt);
        logger.info(&format!(
            "discovered GPT root partition {}",
            probe.dev_path.display()
        ));
        Some(probe)
    } else {
        None
    };

    #[cfg(feature = "verity")]
    let gpt_auto_verity = if params.verity.enabled != Some(false)
        && let Some(ref root_probe) = gpt_auto_probe
    {
        let t_gv = logger.timer_start();
        let res = discover_gpt_auto_verity(
            root_probe,
            probe_opts,
            &params,
            &config,
            &mut loader,
            &listener,
            timeout,
            &logger,
        )?;
        logger.log_timing("init.gpt_auto_verity_discover", t_gv);
        res
    } else {
        None
    };
    #[cfg(feature = "verity")]
    let has_gpt_auto_verity = gpt_auto_verity.is_some();
    #[cfg(not(feature = "verity"))]
    let has_gpt_auto_verity = false;

    let gpt_root_force_ro = gpt_auto_probe
        .as_ref()
        .is_some_and(|p| (p.gpt_flags & blkid::GPT_FLAG_READ_ONLY) != 0);
    let gpt_auto_is_luks = !has_gpt_auto_verity
        && params.luks_mappings.is_empty()
        && gpt_auto_probe
            .as_ref()
            .and_then(|p| p.fs.as_ref())
            .is_some_and(|f| f.fs_type == "crypto_LUKS");

    #[cfg(feature = "luks2")]
    let effective_luks_mappings = {
        let mut list = params.luks_mappings.clone();
        if gpt_auto_is_luks && let Some(ref p) = gpt_auto_probe {
            list.push(LuksMapping {
                device: RootSpec::Path(p.dev_path.to_string_lossy().into_owned()),
                name: "root".to_string(),
                allow_discards: false,
                no_read_workqueue: false,
                no_write_workqueue: false,
                keyfiles: Vec::new(),
                keyfile_offset: 0,
                keyfile_size: None,
                header: None,
            });
        }
        list
    };
    let has_luks_mappings = !params.luks_mappings.is_empty() || gpt_auto_is_luks;

    #[cfg(feature = "ssh")]
    let ssh_cfg = resolve_effective_ssh(&params, &config, has_luks_mappings);
    #[cfg(not(feature = "ssh"))]
    if params.ssh_enabled.unwrap_or(config.ssh.enable) {
        logger.warn("SSH unlock requested, but rooster-init was built without the 'ssh' feature");
    }

    #[cfg(not(feature = "clevis"))]
    if has_luks_mappings && params.luks_clevis && config.features.clevis {
        logger.warn(
            "Clevis auto-unlock configured, but rooster-init was built without the 'clevis' feature",
        );
    }

    #[cfg(feature = "net")]
    let clevis_wants_net = cfg!(feature = "clevis")
        && has_luks_mappings
        && params.luks_clevis
        && config.features.clevis;
    #[cfg(all(feature = "net", feature = "ssh"))]
    let net_cfg =
        resolve_effective_network(&params, &config, ssh_cfg.is_some() || clevis_wants_net);
    #[cfg(all(feature = "net", not(feature = "ssh")))]
    let net_cfg = resolve_effective_network(&params, &config, clevis_wants_net);
    #[cfg(not(feature = "net"))]
    if params.neednet
        || config.network.enable
        || matches!(params.ip, Some(ref ip) if !matches!(ip, IpConfig::Off))
    {
        logger.warn(
            "early network bring-up requested, but rooster-init was built without the 'net' feature",
        );
    }

    #[cfg(all(feature = "net", feature = "ssh"))]
    let (mut configured_net, mut ssh_server) = match (&net_cfg, &ssh_cfg) {
        (Some(ip_cfg), Some((port, auth_keys_sources, host_key_path))) => {
            let _ = listener.ensure_started_with_buses(loader.alias_bus_prefixes());
            let mut ssh_loader = loader.clone_shared();
            let ssh_listener = UeventListener::new_lazy();
            let (net_res, mut srv_res) = thread::scope(|scope| {
                let ssh_handle = scope.spawn(|| {
                    let t_ssh = logger.timer_start();
                    let srv = start_ssh_unlock_server(
                        *port,
                        auth_keys_sources,
                        host_key_path.as_deref(),
                        debug,
                        probe_opts,
                        &params,
                        &config,
                        &mut ssh_loader,
                        &ssh_listener,
                        timeout,
                        &logger,
                    );
                    ssh_listener.stop();
                    logger.log_timing("init.ssh_server_start", t_ssh);
                    srv
                });

                let net_res = bring_up_network_logged(
                    ip_cfg,
                    config.network.timeout_secs,
                    &mut loader,
                    &listener,
                    &logger,
                );

                let srv_res = ssh_handle.join().unwrap_or(None);
                (net_res, srv_res)
            });

            if net_res.is_none() {
                if let Some(ref mut srv) = srv_res {
                    srv.finish_and_shutdown();
                }
                (None, None)
            } else {
                (net_res, srv_res)
            }
        }
        (Some(ip_cfg), None) => (
            bring_up_network_logged(
                ip_cfg,
                config.network.timeout_secs,
                &mut loader,
                &listener,
                &logger,
            ),
            None,
        ),
        (None, _) => (None, None),
    };

    #[cfg(all(feature = "net", not(feature = "ssh")))]
    let mut configured_net = net_cfg.as_ref().and_then(|ip_cfg| {
        bring_up_network_logged(
            ip_cfg,
            config.network.timeout_secs,
            &mut loader,
            &listener,
            &logger,
        )
    });

    let has_verity_boot =
        single_verity_hash.is_some() || has_gpt_auto_verity || config.verity.enable;
    preload_post_unlock_modules(
        &config,
        has_verity_boot,
        has_luks_mappings,
        &mut loader,
        &logger,
    );

    #[cfg(feature = "luks2")]
    let mut wipe_guard = WipeHandleGuard(Vec::new());

    #[cfg(all(feature = "luks2", feature = "net"))]
    let network_available = configured_net.is_some();
    #[cfg(all(feature = "luks2", not(feature = "net")))]
    let network_available = false;

    #[cfg(feature = "luks2")]
    let unlock_res: io::Result<Vec<PathBuf>> = {
        let t_luks = if effective_luks_mappings.is_empty() {
            None
        } else {
            logger.timer_start()
        };
        let res = unlock_luks_mappings(
            &effective_luks_mappings,
            probe_opts,
            &params,
            &config,
            params.luks_tpm2,
            params.luks_fido2,
            params.luks_clevis,
            network_available,
            #[cfg(feature = "ssh")]
            ssh_server.as_ref(),
            &mut loader,
            &listener,
            timeout,
            &logger,
            &mut wipe_guard.0,
        );
        logger.log_timing("init.luks_unlock_all", t_luks);
        res
    };
    #[cfg(not(feature = "luks2"))]
    let unlock_res: io::Result<Vec<PathBuf>> = if has_luks_mappings {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LUKS2 unlock requested, but rooster-init was built without the 'luks2' feature",
        ))
    } else {
        Ok(Vec::new())
    };

    #[cfg(feature = "ssh")]
    if let Some(mut srv) = ssh_server.take() {
        let t_ssh_down = logger.timer_start();
        srv.finish_and_shutdown();
        logger.log_timing("init.ssh_server_shutdown", t_ssh_down);
    }
    #[cfg(feature = "net")]
    if let Some(net) = configured_net.take() {
        if config.network.teardown {
            let t_net_down = logger.timer_start();
            net::teardown_network(&net, &logger);
            logger.log_timing("init.network_teardown", t_net_down);
        } else {
            logger.debug(&format!(
                "keeping network interface {} up across switch_root (network.teardown = false)",
                net.interface
            ));
        }
    }

    let unlocked_mappers = unlock_res?;

    #[cfg(feature = "luks2")]
    if !unlocked_mappers.is_empty() {
        let t_asm = logger.timer_start();
        let mut storage_cache = StorageScanCache::default();
        probe_unlocked_luks_for_storage(&unlocked_mappers, &params, &mut storage_cache);
        assemble_storage(
            &params,
            &config,
            None,
            false,
            &mut loader,
            &mut storage_cache,
            &logger,
        );
        logger.log_timing("init.post_luks_assemble_storage", t_asm);
    }
    #[cfg(not(feature = "luks2"))]
    let _ = unlocked_mappers;

    maybe_resume_from_hibernation(
        &params,
        &config,
        probe_opts,
        &mut loader,
        &listener,
        timeout,
        &logger,
    );

    let t_root = logger.timer_start();
    let _root_mount_flags = if let Some(ref root_hash) = single_verity_hash {
        #[cfg(feature = "verity")]
        {
            mount_single_verity_root(
                root_hash,
                &params,
                &config,
                probe_opts,
                &mut loader,
                &listener,
                timeout,
                &logger,
            )?
        }
        #[cfg(not(feature = "verity"))]
        {
            let _ = root_hash;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "dm-verity requested, but rooster-init was built without the 'verity' feature",
            ));
        }
    } else {
        #[cfg(feature = "verity")]
        let mounted_gpt_verity = if let Some(ref auto_verity) = gpt_auto_verity {
            Some(mount_gpt_auto_verity_root(
                auto_verity,
                &params,
                &config,
                probe_opts,
                &mut loader,
                &listener,
                timeout,
                &logger,
            )?)
        } else {
            None
        };
        #[cfg(not(feature = "verity"))]
        let mounted_gpt_verity: Option<libc::c_ulong> = None;

        if let Some(flags) = mounted_gpt_verity {
            flags
        } else if let Some(ref probe) = gpt_auto_probe {
            if gpt_auto_is_luks {
                let mapped_spec = RootSpec::Path("/dev/mapper/root".to_string());
                let mut mapped_probe = discover_block_device(
                    &mapped_spec,
                    probe_opts,
                    &params,
                    &config,
                    &mut loader,
                    &listener,
                    timeout,
                    &logger,
                )
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for unlocked GPT root /dev/mapper/root",
                    )
                })?;
                mapped_probe.dev_path =
                    preferred_mount_dev_path(&mapped_spec, &mapped_probe).to_path_buf();
                mount_root(
                    &mapped_probe,
                    &params,
                    gpt_root_force_ro,
                    &mut loader,
                    &logger,
                )?
            } else {
                mount_root(probe, &params, gpt_root_force_ro, &mut loader, &logger)?
            }
        } else {
            let root_spec = params.root.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "no root= parameter provided on kernel command line",
                )
            })?;

            let mut probe = discover_block_device(
                &root_spec,
                probe_opts,
                &params,
                &config,
                &mut loader,
                &listener,
                timeout,
                &logger,
            )
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out waiting for root device ({root_spec:?})"),
                )
            })?;
            probe.dev_path = preferred_mount_dev_path(&root_spec, &probe).to_path_buf();

            mount_root(&probe, &params, false, &mut loader, &logger)?
        }
    };
    logger.log_timing("init.root_mount", t_root);

    let t_extra = logger.timer_start();
    mount_extra_mounts(
        &params,
        &config,
        probe_opts,
        &mut loader,
        &listener,
        timeout,
        &logger,
    )?;
    logger.log_timing("init.extra_mounts", t_extra);

    let t_hooks = logger.timer_start();
    run_pre_switch_root_hooks(
        &config.pre_switch_root_hooks,
        Path::new("/newroot"),
        &params.init,
        &mut loader,
        &logger,
    )?;
    logger.log_timing("init.pre_switch_root_hooks", t_hooks);

    #[cfg(feature = "luks2")]
    if !wipe_guard.0.is_empty() {
        let t_wipe = logger.timer_start();
        wipe_guard.join_all();
        logger.log_timing("init.join_argon2_wipe", t_wipe);
    }

    let init_args = vec![params.init.clone()];
    logger.log_timing_mark("init.pre_switch_root");
    debug_log!(&logger, "switching root to {}", params.init);
    listener.stop();
    switch_root::switch_root("/newroot", &params.init, &init_args)
}

fn main() {
    if std::process::id() != 1 && std::env::args().nth(1).as_deref() == Some("--features") {
        let features = compiled_features_str();
        println!(
            "{}",
            if features.is_empty() {
                "none"
            } else {
                features
            }
        );
        return;
    }

    if let Err(e) = run() {
        shell::handle_boot_failure(&e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rooster_common::features::parse_init_features_from_binary;

    #[test]
    fn fallback_throttles_full_scans_until_events_or_expiry() {
        let mut cache = StorageScanCache::default();
        assert!(cache.begin_fallback());
        assert!(!cache.begin_fallback());
        cache.invalidate("vda");
        assert!(cache.begin_fallback());
        cache.last_full_scan = Some(Instant::now() - Duration::from_secs(1));
        assert!(cache.begin_fallback());
    }

    #[test]
    fn storage_misses_expire_and_events_invalidate_device_inventory() {
        let mut cache = StorageScanCache {
            devices: Some(vec!["vda".into()]),
            ..Default::default()
        };
        let fs = crate::blkid::FsInfo {
            fs_type: "ext4",
            uuid: None,
            label: None,
        };
        cache.record_miss(
            "vda",
            &fs,
            ProbeOpts {
                check_md_tail: false,
                check_swap: false,
            },
        );
        assert!(cache.recent_miss("vda"));
        #[cfg(feature = "mdraid")]
        assert!(!cache.non_md.contains("vda"));
        #[cfg(feature = "lvm")]
        assert!(cache.non_lvm.contains("vda"));
        cache
            .misses
            .insert("vda".into(), Instant::now() - Duration::from_secs(1));
        assert!(!cache.recent_miss("vda"));
        cache.record_miss("vda", &fs, ProbeOpts::all());
        cache.invalidate("vda");
        assert!(!cache.recent_miss("vda"));
        assert!(cache.devices.is_none());
        #[cfg(feature = "mdraid")]
        assert!(!cache.non_md.contains("vda"));
        #[cfg(feature = "lvm")]
        assert!(!cache.non_lvm.contains("vda"));
    }

    #[test]
    fn embedded_features_marker_parses_and_matches() {
        let parsed = parse_init_features_from_binary(&INIT_FEATURES_MARKER).unwrap();
        let expected: Vec<String> = if compiled_features_str().is_empty() {
            Vec::new()
        } else {
            compiled_features_str()
                .split(',')
                .map(str::to_string)
                .collect()
        };
        assert_eq!(parsed, expected);
    }

    #[test]
    fn hibernation_resume_writes_offset_and_major_minor() {
        let dir = std::env::temp_dir().join(format!("rooster_resume_test_{}", std::process::id()));
        let _ = stdfs::remove_dir_all(&dir);
        stdfs::create_dir_all(&dir).unwrap();
        stdfs::write(dir.join("resume"), "").unwrap();
        stdfs::write(dir.join("resume_offset"), "").unwrap();

        let logger = Logger::new(false);
        trigger_hibernation_resume_to((8, 2), Some(34816), &dir, &logger).unwrap();

        assert_eq!(
            stdfs::read_to_string(dir.join("resume_offset")).unwrap(),
            "34816"
        );
        assert_eq!(stdfs::read_to_string(dir.join("resume")).unwrap(), "8:2");
        let _ = stdfs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ssh")]
    #[test]
    fn resolve_effective_ssh_supports_luks_targets() {
        let cfg = InitConfig::default();
        assert_eq!(resolve_effective_ssh(&parse_cmdline(""), &cfg, false), None);
        assert_eq!(
            resolve_effective_ssh(&parse_cmdline("rd.ssh=1"), &cfg, false),
            None
        );
        assert_eq!(
            resolve_effective_ssh(
                &parse_cmdline("rd.ssh=1 rd.luks.name=aaaa-bbbb=cryptroot"),
                &cfg,
                true
            ),
            Some((22, vec!["/etc/rooster/authorized_keys".to_string()], None))
        );

        let mut cfg_enabled = InitConfig::default();
        cfg_enabled.ssh.enable = true;
        cfg_enabled.ssh.port = 2222;
        assert_eq!(
            resolve_effective_ssh(
                &parse_cmdline("rd.ssh=0 rd.luks.name=aaaa-bbbb=cryptroot"),
                &cfg_enabled,
                true
            ),
            None
        );
        assert_eq!(
            resolve_effective_ssh(
                &parse_cmdline("rd.luks.name=aaaa-bbbb=cryptroot"),
                &cfg_enabled,
                true
            ),
            Some((2222, vec!["/etc/rooster/authorized_keys".to_string()], None))
        );
        assert_eq!(
            resolve_effective_ssh(
                &parse_cmdline("rd.ssh.port=2200 rd.luks.name=aaaa-bbbb=cryptroot"),
                &cfg_enabled,
                true
            ),
            Some((2200, vec!["/etc/rooster/authorized_keys".to_string()], None))
        );

        let mut cfg_ext = InitConfig::default();
        cfg_ext.ssh.enable = true;
        cfg_ext.ssh.authorized_keys = Some("gpt-auto:esp:/unlock/authorized_keys".to_string());
        cfg_ext.ssh.authorized_keys_files = vec!["/etc/rooster/authorized_keys".to_string()];
        assert_eq!(
            resolve_effective_ssh(
                &parse_cmdline(
                    "rd.luks.name=aaaa-bbbb=cryptroot rd.ssh.authorized_keys=PARTLABEL=esp:/extra_keys"
                ),
                &cfg_ext,
                true
            ),
            Some((
                22,
                vec![
                    "gpt-auto:esp:/unlock/authorized_keys".to_string(),
                    "/etc/rooster/authorized_keys".to_string(),
                    "PARTLABEL=esp:/extra_keys".to_string(),
                ],
                None
            ))
        );
    }

    #[cfg(feature = "net")]
    #[test]
    fn resolve_effective_network_requires_ssh_or_clevis_consumer() {
        let mut cfg = InitConfig::default();
        cfg.network.enable = true;

        assert_eq!(
            resolve_effective_network(&parse_cmdline("ip=dhcp rd.neednet=1"), &cfg, false),
            None
        );
        assert_eq!(
            resolve_effective_network(&parse_cmdline("ip=off"), &cfg, true),
            None
        );
        assert_eq!(
            resolve_effective_network(&parse_cmdline(""), &cfg, true),
            Some(IpConfig::Dhcp { interface: None })
        );
    }

    #[test]
    fn parse_mount_options_handles_flags_and_data() {
        let opts = vec![
            "ro".to_string(),
            "rw".to_string(),
            "nosuid".to_string(),
            "nodev".to_string(),
            "noatime".to_string(),
            "nofail".to_string(),
            "mode=0755".to_string(),
        ];
        let (flags, data) = parse_mount_options(&opts, true, false);
        assert_eq!(flags & (libc::MS_RDONLY as libc::c_ulong), 0);
        assert_ne!(flags & (libc::MS_NOSUID as libc::c_ulong), 0);
        assert_ne!(flags & (libc::MS_NODEV as libc::c_ulong), 0);
        assert_ne!(flags & (libc::MS_NOATIME as libc::c_ulong), 0);
        assert_eq!(data.as_deref(), Some("mode=0755"));

        let (bind_flags, bind_data) = parse_mount_options(&["bind".to_string()], false, false);
        assert_ne!(bind_flags & (libc::MS_BIND as libc::c_ulong), 0);
        assert_eq!(bind_data, None);

        let (ro_flags, _) = parse_mount_options(&["rw".to_string()], false, true);
        assert_ne!(ro_flags & (libc::MS_RDONLY as libc::c_ulong), 0);
    }

    #[test]
    fn resolve_newroot_target_validates_paths() {
        let newroot = Path::new("/newroot");
        assert_eq!(
            resolve_newroot_target(newroot, "/var").unwrap(),
            PathBuf::from("/newroot/var")
        );
        assert_eq!(
            resolve_newroot_target(newroot, "/var/lib/iota/").unwrap(),
            PathBuf::from("/newroot/var/lib/iota")
        );
        assert!(resolve_newroot_target(newroot, "var").is_err());
        assert!(resolve_newroot_target(newroot, "/").is_err());
        assert!(resolve_newroot_target(newroot, "/var/../etc").is_err());
    }

    #[test]
    fn merge_extra_mounts_overrides_matching_target_and_appends_new() {
        let cfg = vec![
            MountConfig {
                source: "gpt-auto:var".to_string(),
                target: "/var".to_string(),
                fstype: Some("xfs".to_string()),
                options: Vec::new(),
                required: true,
            },
            MountConfig {
                source: "tmpfs".to_string(),
                target: "/etc".to_string(),
                fstype: Some("tmpfs".to_string()),
                options: vec!["mode=0755".to_string()],
                required: true,
            },
        ];
        let cmd = vec![
            MountConfig {
                source: "/dev/mapper/var".to_string(),
                target: "/var/".to_string(),
                fstype: Some("xfs".to_string()),
                options: vec!["noatime".to_string()],
                required: false,
            },
            MountConfig {
                source: "PARTLABEL=efi".to_string(),
                target: "/boot".to_string(),
                fstype: Some("vfat".to_string()),
                options: Vec::new(),
                required: true,
            },
        ];
        let merged = merge_extra_mounts(&cfg, &cmd);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].source, "/dev/mapper/var");
        assert_eq!(merged[0].options, vec!["noatime"]);
        assert!(!merged[0].required);
        assert_eq!(merged[1].target, "/etc");
        assert_eq!(merged[2].target, "/boot");
    }

    #[test]
    fn run_pre_switch_root_hooks_executes_in_order_and_propagates_errors() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("rooster_hooks_test_{}", std::process::id()));
        let _ = stdfs::remove_dir_all(&dir);
        stdfs::create_dir_all(&dir).unwrap();
        let newroot = dir.join("newroot");
        stdfs::create_dir_all(&newroot).unwrap();
        let log_file = dir.join("order.log");

        let hook1 = dir.join("hook1.sh");
        stdfs::write(
            &hook1,
            format!(
                "#!/bin/sh\nprintf '1:%s:%s:%s:%s\\n' \"$1\" \"$ROOSTER_NEWROOT\" \"$SYSROOT\" \"$ROOSTER_INIT\" >> {}\n",
                log_file.display()
            ),
        )
        .unwrap();
        stdfs::set_permissions(&hook1, stdfs::Permissions::from_mode(0o755)).unwrap();

        let hook2 = dir.join("hook2.sh");
        stdfs::write(
            &hook2,
            format!(
                "#!/bin/sh\nprintf '2:%s\\n' \"$NEWROOT\" >> {}\n",
                log_file.display()
            ),
        )
        .unwrap();
        stdfs::set_permissions(&hook2, stdfs::Permissions::from_mode(0o755)).unwrap();

        let logger = Logger::new(false);
        let mut loader = ModuleLoader::from_dir(
            PathBuf::from("/nonexistent"),
            std::iter::empty::<String>(),
            std::collections::HashSet::new(),
            std::collections::HashMap::new(),
            KernelBackend,
        );
        run_pre_switch_root_hooks(
            &[
                InitHook::Path(hook1.to_string_lossy().into_owned()),
                InitHook::Path(hook2.to_string_lossy().into_owned()),
            ],
            &newroot,
            "/lib/systemd/systemd",
            &mut loader,
            &logger,
        )
        .unwrap();

        let recorded = stdfs::read_to_string(&log_file).unwrap();
        let nr = newroot.to_string_lossy();
        assert_eq!(
            recorded,
            format!("1:{nr}:{nr}:{nr}:/lib/systemd/systemd\n2:{nr}\n")
        );

        let fail_hook = dir.join("fail.sh");
        stdfs::write(&fail_hook, "#!/bin/sh\nexit 42\n").unwrap();
        stdfs::set_permissions(&fail_hook, stdfs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            run_pre_switch_root_hooks(
                &[InitHook::Path(fail_hook.to_string_lossy().into_owned())],
                &newroot,
                "/sbin/init",
                &mut loader,
                &logger,
            )
            .is_err()
        );

        let missing_hook = dir.join("does_not_exist.sh");
        assert!(
            run_pre_switch_root_hooks(
                &[InitHook::Path(missing_hook.to_string_lossy().into_owned())],
                &newroot,
                "/sbin/init",
                &mut loader,
                &logger,
            )
            .is_err()
        );

        let _ = stdfs::remove_dir_all(&dir);
    }

    #[test]
    fn tmpfiles_hook_creates_dirs_files_uuids_symlinks_and_adjusts_modes() {
        let dir =
            std::env::temp_dir().join(format!("rooster_tmpfiles_test_{}", std::process::id()));
        let _ = stdfs::remove_dir_all(&dir);
        let newroot = dir.join("newroot");
        stdfs::create_dir_all(newroot.join("var")).unwrap();
        let uuid_src = dir.join("uuid");
        stdfs::write(&uuid_src, "12345678-90ab-cdef-1234-567890abcdef\n").unwrap();

        // Pre-create a non-empty file to verify f does not clobber existing contents.
        stdfs::create_dir_all(newroot.join("var/existing")).unwrap();
        stdfs::write(newroot.join("var/existing/keep"), "preserve-me\n").unwrap();
        // Pre-create an empty file to verify f populates empty files.
        stdfs::write(newroot.join("var/existing/empty"), "").unwrap();

        let logger = Logger::new(false);
        let cfg = TmpfilesHookConfig {
            when_mounted: None,
            entries: vec![
                "d /var/lib/ssh 0700 - - -".to_string(),
                "f /var/lib/iota/machine-id 0444 - - - %random_uuid_hex".to_string(),
                "f /var/existing/keep 0644 - - - overwritten".to_string(),
                "f /var/existing/empty 0640 - - - populated".to_string(),
                "L /etc/mtab - - - - /proc/self/mounts".to_string(),
                "z /var/existing/empty 0600 - - -".to_string(),
            ],
        };
        run_tmpfiles_hook(&cfg, &newroot, &uuid_src, &logger).unwrap();

        let ssh_mode = stdfs::metadata(newroot.join("var/lib/ssh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ssh_mode, 0o700);

        assert_eq!(
            stdfs::read_to_string(newroot.join("var/lib/iota/machine-id")).unwrap(),
            "1234567890abcdef1234567890abcdef\n"
        );
        let mid_mode = stdfs::metadata(newroot.join("var/lib/iota/machine-id"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mid_mode, 0o444);

        assert_eq!(
            stdfs::read_to_string(newroot.join("var/existing/keep")).unwrap(),
            "preserve-me\n"
        );
        assert_eq!(
            stdfs::read_to_string(newroot.join("var/existing/empty")).unwrap(),
            "populated"
        );
        let empty_mode = stdfs::metadata(newroot.join("var/existing/empty"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(empty_mode, 0o600);

        assert_eq!(
            stdfs::read_link(newroot.join("etc/mtab")).unwrap(),
            Path::new("/proc/self/mounts")
        );

        let _ = stdfs::remove_dir_all(&dir);
    }

    #[test]
    fn exec_hook_handles_args_require_files_marker_and_ignore_errors() {
        let dir =
            std::env::temp_dir().join(format!("rooster_exec_hook_test_{}", std::process::id()));
        let _ = stdfs::remove_dir_all(&dir);
        let newroot = dir.join("newroot");
        stdfs::create_dir_all(newroot.join("etc")).unwrap();
        let out_log = dir.join("exec.log");

        let script = dir.join("run.sh");
        stdfs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s:%s\\n' \"$1\" \"$2\" >> {}\n",
                out_log.display()
            ),
        )
        .unwrap();
        stdfs::set_permissions(&script, stdfs::Permissions::from_mode(0o755)).unwrap();

        let logger = Logger::new(false);

        // Skips when require_files is missing.
        let skipped_req = ExecHookConfig {
            program: script.to_string_lossy().into_owned(),
            args: vec!["a".to_string(), "b".to_string()],
            require_files: vec!["/etc/missing".to_string()],
            ..ExecHookConfig::default()
        };
        run_exec_hook(&skipped_req, &newroot, "/sbin/init", &logger).unwrap();
        assert!(!out_log.exists());

        // Runs once and creates marker_file; second invocation skips.
        stdfs::write(newroot.join("etc/present"), "ok").unwrap();
        let marked = ExecHookConfig {
            program: script.to_string_lossy().into_owned(),
            args: vec!["hello".to_string(), "world".to_string()],
            require_files: vec!["/etc/present".to_string()],
            marker_file: Some("/etc/.ran".to_string()),
            ..ExecHookConfig::default()
        };
        run_exec_hook(&marked, &newroot, "/sbin/init", &logger).unwrap();
        run_exec_hook(&marked, &newroot, "/sbin/init", &logger).unwrap();
        assert_eq!(stdfs::read_to_string(&out_log).unwrap(), "hello:world\n");
        assert!(newroot.join("etc/.ran").exists());

        // Failure removes marker_file; ignore_errors allows continuing.
        let fail_script = dir.join("fail.sh");
        stdfs::write(&fail_script, "#!/bin/sh\nexit 1\n").unwrap();
        stdfs::set_permissions(&fail_script, stdfs::Permissions::from_mode(0o755)).unwrap();

        let fail_with_marker = ExecHookConfig {
            program: fail_script.to_string_lossy().into_owned(),
            marker_file: Some("/etc/.fail-marker".to_string()),
            ignore_errors: false,
            ..ExecHookConfig::default()
        };
        assert!(run_exec_hook(&fail_with_marker, &newroot, "/sbin/init", &logger).is_err());
        assert!(!newroot.join("etc/.fail-marker").exists());

        let fail_ignored = ExecHookConfig {
            program: fail_script.to_string_lossy().into_owned(),
            ignore_errors: true,
            ..ExecHookConfig::default()
        };
        run_exec_hook(&fail_ignored, &newroot, "/sbin/init", &logger).unwrap();

        let _ = stdfs::remove_dir_all(&dir);
    }

    #[test]
    fn preferred_mount_dev_path_preserves_mapper_path() {
        let probe = DeviceProbe {
            dev_path: PathBuf::from("/dev/dm-0"),
            fs: None,
            part_uuid: None,
            part_label: None,
            part_type_guid: None,
            gpt_flags: 0,
            major_minor: Some((252, 0)),
        };

        assert_eq!(
            preferred_mount_dev_path(&RootSpec::Path("/dev/mapper/var".to_string()), &probe),
            Path::new("/dev/mapper/var")
        );
        assert_eq!(
            preferred_mount_dev_path(&RootSpec::Path("/dev/vda8".to_string()), &probe),
            Path::new("/dev/dm-0")
        );
        assert_eq!(
            preferred_mount_dev_path(&RootSpec::Label("var".to_string()), &probe),
            Path::new("/dev/dm-0")
        );
    }

    #[test]
    fn absent_device_should_wait_for_coldplug() {
        let dev = "/dev/rooster_review_absent";
        assert!(!Path::new(dev).exists());
        let result = scan_existing_block_devices(
            &RootSpec::Path(dev.into()),
            ProbeOpts::all(),
            &mut StorageScanCache::default(),
            &mut PartitionCache::default(),
            &Logger::new(false),
        );
        assert!(result.is_none(), "premature match: {result:?}");
    }
}
