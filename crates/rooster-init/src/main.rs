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
#[cfg(any(feature = "luks2", all(feature = "zfs", feature = "ssh")))]
mod prompt;
#[cfg(feature = "selinux")]
mod selinux;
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
#[cfg(feature = "zfs")]
mod zfs;

#[cfg(any(feature = "verity", feature = "zfs"))]
use crate::blkid::probe_block_device;
use crate::blkid::{
    DeviceProbe, PartitionCache, ProbeOpts, UeventHint, matches_root_spec,
    probe_block_device_for_spec,
};
use crate::log::Logger;
use crate::modules::{KernelBackend, ModuleLoader};
#[cfg(feature = "ssh")]
use crate::ssh::{HostKey, SshUnlockServer, parse_authorized_keys, parse_openssh_private_key};
use crate::uevent::{Uevent, UeventListener};
#[cfg(feature = "verity")]
use rooster_common::cmdline::parse_root_spec;
use rooster_common::cmdline::{BootParams, IpConfig, RootSpec, parse_cmdline};
#[cfg(feature = "luks2")]
use rooster_common::cmdline::{KeyfileSource, LuksHeaderSource, LuksMapping};
#[cfg(feature = "net")]
use rooster_common::cmdline::{parse_ipv4, parse_ipv4_cidr};
use rooster_common::config::InitConfig;
use rooster_common::features::{INIT_FEATURES_PREFIX, INIT_FEATURES_SUFFIX};
use std::fs as stdfs;
#[cfg(feature = "luks2")]
use std::fs::OpenOptions;
use std::io;
#[cfg(any(feature = "luks2", feature = "verity"))]
use std::io::Read;
#[cfg(feature = "luks2")]
use std::io::Write;
#[cfg(feature = "luks2")]
use std::io::{Seek, SeekFrom};
#[cfg(feature = "ssh")]
use std::net::SocketAddr;
#[cfg(feature = "luks2")]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
#[cfg(feature = "luks2")]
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
    #[cfg(feature = "selinux")]
    "selinux",
    #[cfg(feature = "ssh")]
    "ssh",
    #[cfg(feature = "tpm2")]
    "tpm2",
    #[cfg(feature = "verity")]
    "verity",
    #[cfg(feature = "zfs")]
    "zfs",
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

fn scan_existing_block_devices(
    spec: &RootSpec,
    probe_opts: ProbeOpts,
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
        if let Some(name) = candidate
            && let Some(probe) = probe_block_device_for_spec(&name, spec, probe_opts, None, None)
            && matches_root_spec(&probe, spec)
        {
            return Some(probe);
        }
    }

    let entries = stdfs::read_dir("/sys/class/block").ok()?;
    let block_dir = Path::new("/sys/class/block");
    let mut parts = Vec::new();
    let mut disks = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if block_dir.join(&name).join("partition").exists() {
            parts.push(name);
        } else {
            disks.push(name);
        }
    }

    let mut part_cache = PartitionCache::default();
    for name in parts.into_iter().chain(disks) {
        if let Some(probe) =
            probe_block_device_for_spec(&name, spec, probe_opts, None, Some(&mut part_cache))
        {
            logger.debug(&format!(
                "probed {}: fs={:?} partuuid={:?}",
                probe.dev_path.display(),
                probe.fs.as_ref().map(|f| f.fs_type),
                probe.part_uuid
            ));
            if matches_root_spec(&probe, spec) {
                return Some(probe);
            }
        }
    }
    None
}

#[derive(Default)]
struct StorageScanCache {
    #[cfg(feature = "mdraid")]
    non_md: std::collections::HashSet<String>,
    #[cfg(feature = "lvm")]
    non_lvm: std::collections::HashSet<String>,
}

impl StorageScanCache {
    fn invalidate(&mut self, dev: &str) {
        #[cfg(feature = "mdraid")]
        self.non_md.remove(dev);
        #[cfg(feature = "lvm")]
        self.non_lvm.remove(dev);
        #[cfg(not(any(feature = "mdraid", feature = "lvm")))]
        let _ = dev;
    }
}

fn assemble_storage(
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
    cache: &mut StorageScanCache,
    logger: &Logger,
) -> bool {
    #[cfg(not(any(feature = "mdraid", feature = "lvm")))]
    {
        let _ = (params, loader, cache, logger);
        false
    }
    #[cfg(any(feature = "mdraid", feature = "lvm"))]
    {
        let mut changed = false;
        #[cfg(feature = "mdraid")]
        if params.md_enabled
            && mdraid::assemble_mdraid(params, loader, &mut cache.non_md, logger) > 0
        {
            changed = true;
        }
        #[cfg(feature = "lvm")]
        if params.lvm_enabled && lvm::assemble_lvm(params, loader, &mut cache.non_lvm, logger) > 0 {
            changed = true;
        }
        changed
    }
}

fn handle_uevent_for_spec(
    ev: &Uevent,
    spec: &RootSpec,
    probe_opts: ProbeOpts,
    loader: &mut ModuleLoader<KernelBackend>,
    storage_cache: &mut StorageScanCache,
    logger: &Logger,
) -> (Option<DeviceProbe>, bool) {
    if let Some(ref modalias) = ev.modalias {
        loader.load_by_modalias_async(modalias, Some(logger));
    }
    if ev.subsystem == "block"
        && (ev.action == "add" || ev.action == "change")
        && let Some(ref devname) = ev.devname
    {
        let short = devname.rsplit('/').next().unwrap_or(devname);
        if ev.action == "change" {
            storage_cache.invalidate(short);
        }
        let hint = UeventHint {
            major_minor: ev.major.zip(ev.minor),
            partn: ev.partn,
            part_label: ev.partname.as_deref(),
        };
        if let Some(probe) = probe_block_device_for_spec(short, spec, probe_opts, Some(&hint), None)
            && matches_root_spec(&probe, spec)
        {
            return (Some(probe), true);
        }
        return (None, true);
    }
    (None, false)
}

fn discover_block_device(
    spec: &RootSpec,
    probe_opts: ProbeOpts,
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> Option<DeviceProbe> {
    if let Some(found) = scan_existing_block_devices(spec, probe_opts, logger) {
        return Some(found);
    }
    let mut storage_cache = StorageScanCache::default();
    // Start netlink + background coldplug before storage assembly so uevents queue up immediately.
    let _ = listener.ensure_started();
    if assemble_storage(params, loader, &mut storage_cache, logger)
        && let Some(found) = scan_existing_block_devices(spec, probe_opts, logger)
    {
        return Some(found);
    }

    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let poll_ms = remaining.as_millis().min(200) as i32;
        match listener.poll_event(poll_ms) {
            Ok(Some(ev)) => {
                let (found, mut saw_block) = handle_uevent_for_spec(
                    &ev,
                    spec,
                    probe_opts,
                    loader,
                    &mut storage_cache,
                    logger,
                );
                if let Some(probe) = found {
                    return Some(probe);
                }
                while let Ok(Some(queued)) = listener.poll_event(0) {
                    let (q_found, q_block) = handle_uevent_for_spec(
                        &queued,
                        spec,
                        probe_opts,
                        loader,
                        &mut storage_cache,
                        logger,
                    );
                    if let Some(probe) = q_found {
                        return Some(probe);
                    }
                    saw_block |= q_block;
                }
                if saw_block
                    && assemble_storage(params, loader, &mut storage_cache, logger)
                    && let Some(found) = scan_existing_block_devices(spec, probe_opts, logger)
                {
                    return Some(found);
                }
            }
            Ok(None) => {
                // Periodic fallback scan in case a device node appeared slightly after uevent.
                let _ = assemble_storage(params, loader, &mut storage_cache, logger);
                if let Some(found) = scan_existing_block_devices(spec, probe_opts, logger) {
                    return Some(found);
                }
            }
            Err(e) => {
                logger.warn(&format!("uevent poll error: {e}"));
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    let _ = assemble_storage(params, loader, &mut storage_cache, logger);
    scan_existing_block_devices(spec, probe_opts, logger)
}

#[cfg(feature = "zfs")]
fn any_zfs_member_present() -> bool {
    let Ok(entries) = stdfs::read_dir("/sys/class/block") else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(probe) = probe_block_device(&name)
            && probe
                .fs
                .as_ref()
                .is_some_and(|fs| fs.fs_type == "zfs_member")
        {
            return true;
        }
    }
    false
}

#[cfg(feature = "zfs")]
fn wait_for_zfs_members(
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) {
    if any_zfs_member_present() {
        return;
    }
    let mut storage_cache = StorageScanCache::default();
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let poll_ms = remaining.as_millis().min(200) as i32;
        match listener.poll_event(poll_ms) {
            Ok(Some(ev)) => {
                if let Some(ref modalias) = ev.modalias {
                    loader.load_by_modalias_async(modalias, Some(logger));
                }
                if ev.subsystem == "block" {
                    if ev.action == "change"
                        && let Some(ref devname) = ev.devname
                    {
                        let short = devname.rsplit('/').next().unwrap_or(devname);
                        storage_cache.invalidate(short);
                    }
                    let _ = assemble_storage(params, loader, &mut storage_cache, logger);
                    if any_zfs_member_present() {
                        return;
                    }
                }
            }
            Ok(None) => {
                let _ = assemble_storage(params, loader, &mut storage_cache, logger);
                if any_zfs_member_present() {
                    return;
                }
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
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

    let mut flags: libc::c_ulong = 0;
    if !params.rw {
        flags |= libc::MS_RDONLY as libc::c_ulong;
    }

    let mut data_opts = Vec::new();
    for flag in &params.rootflags {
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
            other => data_opts.push(other.to_string()),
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

    let dev_str = probe.dev_path.to_string_lossy();
    logger.debug(&format!(
        "mounting {} as {} ({}) onto /newroot",
        dev_str,
        fstype,
        if (flags & libc::MS_RDONLY as libc::c_ulong) != 0 {
            "ro"
        } else {
            "rw"
        }
    ));

    match syscall::mount(
        Some(&dev_str),
        "/newroot",
        Some(fstype),
        flags,
        data.as_deref(),
    ) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {
            let _ = loader.load_module(fstype, Some(logger));
            syscall::mount(
                Some(&dev_str),
                "/newroot",
                Some(fstype),
                flags,
                data.as_deref(),
            )?;
        }
        Err(e) => return Err(e),
    }
    Ok(flags)
}

#[cfg(feature = "luks2")]
fn load_dm_crypt_modules(cipher: &str, loader: &mut ModuleLoader<KernelBackend>, logger: &Logger) {
    for mod_name in ["dm_mod", "dm_crypt"] {
        if let Err(e) = loader.load_module(mod_name, Some(logger)) {
            logger.debug(&format!(
                "module '{mod_name}' not loaded (may be built-in): {e}"
            ));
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

    for (needle, candidates) in [
        ("xts", ["xts", "cryptd", "crypto_simd"].as_slice()),
        ("cbc", ["cbc"].as_slice()),
        ("essiv", ["essiv"].as_slice()),
        ("aes", ["aes_generic", "aesni_intel"].as_slice()),
        ("sha1", ["sha1_generic"].as_slice()),
        ("sha256", ["sha256_generic"].as_slice()),
        ("sha512", ["sha512_generic"].as_slice()),
    ] {
        if cipher.contains(needle) {
            for mod_name in candidates {
                let _ = loader.load_module(mod_name, Some(logger));
            }
        }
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
            logger.debug(&format!(
                "module '{mod_name}' not loaded (may be built-in): {e}"
            ));
        }
    }

    loader.load_by_modalias(&format!("crypto-{algorithm}"), Some(logger));

    for mod_name in [
        "sha256_generic",
        "sha256_ssse3",
        "sha512_generic",
        "sha1_generic",
        "crc32c_generic",
    ] {
        let _ = loader.load_module(mod_name, Some(logger));
    }
}

#[cfg(feature = "luks2")]
const MAX_LUKS_AUX_FILE_BYTES: usize = 16 * 1024 * 1024;

#[cfg(feature = "luks2")]
fn read_file_slice(
    path: &Path,
    offset: u64,
    size: Option<usize>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut f = stdfs::File::open(path)?;
    if offset > 0 {
        f.seek(SeekFrom::Start(offset))?;
    }
    let max_read = size
        .unwrap_or(MAX_LUKS_AUX_FILE_BYTES)
        .min(MAX_LUKS_AUX_FILE_BYTES);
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

#[cfg(feature = "luks2")]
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
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let probe = discover_block_device(
        dev_spec, probe_opts, params, loader, listener, timeout, logger,
    )
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("timed out waiting for auxiliary LUKS device ({dev_spec:?})"),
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
        candidates.extend(["ext4", "vfat", "ext2", "xfs", "btrfs"]);
    }

    let mut mounted = false;
    let mut last_err = None;
    for fs_cand in candidates {
        match syscall::mount(Some(&dev_str), &mnt_str, Some(fs_cand), flags, None) {
            Ok(()) => {
                mounted = true;
                break;
            }
            Err(e) if e.raw_os_error() == Some(libc::ENODEV) => {
                let _ = loader.load_module(fs_cand, Some(logger));
                match syscall::mount(Some(&dev_str), &mnt_str, Some(fs_cand), flags, None) {
                    Ok(()) => {
                        mounted = true;
                        break;
                    }
                    Err(e2) => last_err = Some(e2),
                }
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
            let hdr_probe =
                discover_block_device(spec, probe_opts, params, loader, listener, timeout, logger)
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
                    device, probe_opts, params, loader, listener, timeout, logger,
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
                loader,
                listener,
                timeout,
                logger,
            ),
        };
        match res {
            Ok(bytes) => {
                logger.debug(&format!(
                    "loaded keyfile #{} ({} bytes) for {}",
                    kf_idx + 1,
                    bytes.len(),
                    mapping.name
                ));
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
#[allow(clippy::too_many_arguments)]
fn unlock_luks_mappings(
    mappings: &[LuksMapping],
    probe_opts: ProbeOpts,
    params: &BootParams,
    enable_tpm2: bool,
    enable_fido2: bool,
    enable_clevis: bool,
    network_available: bool,
    #[cfg(feature = "ssh")] ssh_server: Option<&SshUnlockServer>,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<()> {
    for (vol_idx, mapping) in mappings.iter().enumerate() {
        logger.info(&format!(
            "waiting for encrypted device {:?} -> {}",
            mapping.device, mapping.name
        ));
        let probe = discover_block_device(
            &mapping.device,
            probe_opts,
            params,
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

        let maj_min = probe.major_minor.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "missing major:minor for LUKS backing device {}",
                    probe.dev_path.display()
                ),
            )
        })?;

        let (header_path, temp_header) = resolve_luks_header_path(
            mapping,
            &probe.dev_path,
            vol_idx,
            probe_opts,
            params,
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
        logger.debug(&format!(
            "LUKS{} header on {}: uuid={} label={:?}",
            header.version(),
            header_path.display(),
            header.uuid(),
            header.label()
        ));

        let preloaded_keyfiles = preload_luks_keyfiles(
            mapping, vol_idx, probe_opts, params, loader, listener, timeout, logger,
        );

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
        );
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

        load_dm_crypt_modules(&vol.cipher, loader, logger);
        wait_for_dm_control()?;

        let mapper_path = dm::activate_crypt_device(mapping, &probe.dev_path, maj_min, &vol)?;
        logger.info(&format!(
            "unlocked LUKS{} volume {} -> {}",
            vol.luks_version,
            probe.dev_path.display(),
            mapper_path.display()
        ));
    }
    Ok(())
}

#[cfg(feature = "ssh")]
fn resolve_effective_ssh(
    params: &BootParams,
    config: &InitConfig,
    has_unlock_targets: bool,
) -> Option<(u16, String, Option<String>)> {
    let enabled = params.ssh_enabled.unwrap_or(config.ssh.enable);
    if !enabled || !has_unlock_targets {
        return None;
    }
    let port = params.ssh_port.unwrap_or(config.ssh.port);
    let auth_keys = config
        .ssh
        .authorized_keys
        .clone()
        .unwrap_or_else(|| "/etc/rooster/authorized_keys".to_string());
    Some((port, auth_keys, config.ssh.host_key.clone()))
}

#[cfg(feature = "net")]
fn resolve_effective_network(
    params: &BootParams,
    config: &InitConfig,
    ssh_active: bool,
) -> Option<IpConfig> {
    if let Some(ref ip) = params.ip {
        return match ip {
            IpConfig::Off => None,
            other => Some(other.clone()),
        };
    }

    if !(params.neednet || config.network.enable || ssh_active) {
        return None;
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

#[cfg(feature = "ssh")]
fn start_ssh_unlock_server(
    port: u16,
    auth_keys_path: &str,
    host_key_path: Option<&str>,
    debug: bool,
    logger: &Logger,
) -> Option<SshUnlockServer> {
    let auth_raw = match stdfs::read_to_string(auth_keys_path) {
        Ok(s) => s,
        Err(e) => {
            logger.warn(&format!(
                "SSH unlock enabled but failed to read authorized_keys {auth_keys_path}: {e}"
            ));
            return None;
        }
    };
    let authorized_keys = parse_authorized_keys(&auth_raw);
    if authorized_keys.is_empty() {
        logger.warn(&format!(
            "SSH unlock enabled but no valid keys found in {auth_keys_path}"
        ));
        return None;
    }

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

    let bind_addr = SocketAddr::from(([0, 0, 0, 0], port));
    match SshUnlockServer::start(bind_addr, authorized_keys, host_key, Logger::new(debug)) {
        Ok(srv) => Some(srv),
        Err(e) => {
            logger.warn(&format!(
                "failed to start SSH unlock server on port {port}: {e}"
            ));
            None
        }
    }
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
fn discover_gpt_verity_sig_for_hash(
    hash_probe: &DeviceProbe,
    data_probe: &DeviceProbe,
    root_hash: &str,
    probe_opts: ProbeOpts,
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<Option<verity::VerityRootHashSig>> {
    let Some(sig_guid) = blkid::native_gpt_root_verity_sig_type_guid() else {
        return Ok(None);
    };
    let Some(parent_disk) = hash_probe
        .dev_path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(blkid::find_parent_disk_name)
        .or_else(|| {
            data_probe
                .dev_path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(blkid::find_parent_disk_name)
        })
    else {
        return Ok(None);
    };
    let Ok(parts) = blkid::probe_disk_gpt_partitions(&parent_disk) else {
        return Ok(None);
    };
    let sig_parts = verity::filter_auto_gpt_partitions(&parts, sig_guid);
    for sig_part in sig_parts {
        let spec = blkid::part_spec_for_sibling(&parent_disk, sig_part);
        let Some(sig_probe) =
            discover_block_device(&spec, probe_opts, params, loader, listener, timeout, logger)
        else {
            continue;
        };
        match verity::read_verity_sig_partition(&sig_probe.dev_path) {
            Ok(data) if data.root_hash == root_hash => {
                logger.info(&format!(
                    "discovered GPT verity-sig partition {} matching root hash",
                    sig_probe.dev_path.display()
                ));
                return Ok(Some(verity::VerityRootHashSig::Pkcs7(data.signature)));
            }
            Ok(_) => {}
            Err(e) => {
                logger.warn(&format!(
                    "ignoring unreadable GPT verity-sig partition {}: {e}",
                    sig_probe.dev_path.display()
                ));
            }
        }
    }
    Ok(None)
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
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<(PathBuf, libc::c_ulong)> {
    let data_probe = discover_block_device(
        data_spec, probe_opts, params, loader, listener, timeout, logger,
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
            hash_spec, probe_opts, params, loader, listener, timeout, logger,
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

    let mut hash_file = stdfs::File::open(&hash_probe.dev_path)?;
    let sb = verity::parse_verity_superblock(&mut hash_file, hash_offset)?;
    let root_hash = verity::normalize_root_hash(root_hash_raw)?;
    let hash_start_block = verity::compute_hash_start_block(hash_offset, sb.hash_block_size)?;

    logger.debug(&format!(
        "dm-verity superblock on {}: alg={} data_bs={} hash_bs={} data_blocks={} hash_start={}",
        hash_probe.dev_path.display(),
        sb.algorithm,
        sb.data_block_size,
        sb.hash_block_size,
        sb.data_blocks,
        hash_start_block
    ));

    load_dm_verity_modules(&sb.algorithm, loader, logger);
    wait_for_dm_control()?;

    let (key_desc, added_key_id) = if let Some(sig) = root_hash_sig {
        let (desc, key_id) = verity::load_verity_sig_key(verity_name, sig)?;
        logger.debug(&format!(
            "prepared dm-verity root hash signature key '{desc}' (temporary_id={key_id:?})"
        ));
        (Some(desc), key_id)
    } else if params.gpt_auto {
        if let Some(sig) = discover_gpt_verity_sig_for_hash(
            &hash_probe,
            &data_probe,
            &root_hash,
            probe_opts,
            params,
            loader,
            listener,
            timeout,
            logger,
        )? {
            let (desc, key_id) = verity::load_verity_sig_key(verity_name, &sig)?;
            logger.debug(&format!(
                "prepared dm-verity root hash signature key '{desc}' from GPT verity-sig partition (temporary_id={key_id:?})"
            ));
            (Some(desc), key_id)
        } else {
            (None, None)
        }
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

    logger.info(&format!(
        "activated dm-verity device {} (data={}, hash={})",
        mapper_path.display(),
        data_probe.dev_path.display(),
        hash_probe.dev_path.display()
    ));

    let mount_res = (|| -> io::Result<libc::c_ulong> {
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
        verify_mounted_init(&params.init)?;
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
        let Some(sig_probe) =
            discover_block_device(&spec, probe_opts, params, loader, listener, timeout, logger)
        else {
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
            d_spec, probe_opts, params, loader, listener, timeout, logger,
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
            logger.debug(&format!(
                "wrote hibernation resume_offset={off} to {}",
                offset_path.display()
            ));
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
    let Some(probe) = discover_block_device(
        resume_spec,
        probe_opts,
        params,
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
    fs::mount_virtual_filesystems()?;

    let config = read_init_config();
    let cmdline_str = stdfs::read_to_string("/proc/cmdline").unwrap_or_default();
    let params = parse_cmdline(&cmdline_str);

    let debug = config.debug || params.debug;
    let logger = Logger::new(debug);
    logger.debug("rooster-init starting");
    let features_str = compiled_features_str();
    logger.debug(&format!(
        "features: {}",
        if features_str.is_empty() {
            "none"
        } else {
            features_str
        }
    ));
    logger.debug(&format!("cmdline: {}", cmdline_str.trim()));

    let probe_opts = ProbeOpts::for_boot(&params, &config);

    let mut loader = ModuleLoader::from_dir(
        PathBuf::from("/usr/lib/modules"),
        config.builtin_modules.clone(),
        params.blacklist.clone(),
        params.module_params.clone(),
        KernelBackend,
    );

    for m in &config.modules_force_load {
        if let Err(e) = loader.load_module(m, Some(&logger)) {
            logger.warn(&format!("force-load module '{m}' failed: {e}"));
        }
    }

    let listener = UeventListener::new_lazy();

    if let Some(delay) = params.rootdelay
        && delay > 0
    {
        listener.ensure_started()?;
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

    let zfs_active = params.zfs_enabled
        && (matches!(params.root, Some(RootSpec::Zfs(_)))
            || params.rootfstype.as_deref() == Some("zfs")
            || config.zfs.enable);

    let gpt_auto_needed = single_verity_hash.is_none()
        && !zfs_active
        && (matches!(params.root, Some(RootSpec::GptAuto))
            || (params.root.is_none() && params.gpt_auto));

    let gpt_auto_probe = if gpt_auto_needed {
        logger.info("probing GPT discoverable root partition");
        let probe = discover_block_device(
            &RootSpec::GptAuto,
            probe_opts,
            &params,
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
        discover_gpt_auto_verity(
            root_probe,
            probe_opts,
            &params,
            &mut loader,
            &listener,
            timeout,
            &logger,
        )?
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

    #[cfg(feature = "zfs")]
    let zfs_root_target = if single_verity_hash.is_none() {
        zfs::resolve_zfs_root_target(&params, &config)
    } else {
        None
    };
    #[cfg(feature = "zfs")]
    #[cfg_attr(not(any(feature = "net", feature = "ssh")), allow(unused_variables))]
    let has_zfs_unlock_target = zfs_root_target.is_some();
    #[cfg(not(feature = "zfs"))]
    #[cfg_attr(not(any(feature = "net", feature = "ssh")), allow(unused_variables))]
    let has_zfs_unlock_target = false;

    #[cfg(feature = "ssh")]
    let ssh_cfg =
        resolve_effective_ssh(&params, &config, has_luks_mappings || has_zfs_unlock_target);
    #[cfg(not(feature = "ssh"))]
    if params.ssh_enabled.unwrap_or(config.ssh.enable) {
        logger.warn("SSH unlock requested, but rooster-init was built without the 'ssh' feature");
    }

    #[cfg(not(feature = "clevis"))]
    if has_luks_mappings && params.luks_clevis && config.clevis.enable {
        logger.warn(
            "Clevis auto-unlock configured, but rooster-init was built without the 'clevis' feature",
        );
    }

    #[cfg(feature = "net")]
    let clevis_wants_net =
        cfg!(feature = "clevis") && has_luks_mappings && params.luks_clevis && config.clevis.enable;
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

    #[cfg(feature = "net")]
    let mut configured_net = if let Some(ref ip_cfg) = net_cfg {
        let net_timeout = Duration::from_secs(config.network.timeout_secs.max(1));
        match net::bring_up_network(ip_cfg, &mut loader, &listener, net_timeout, &logger) {
            Ok(net) => Some(net),
            Err(e) => {
                logger.warn(&format!("early network bring-up failed: {e}"));
                None
            }
        }
    } else {
        None
    };

    #[cfg(feature = "ssh")]
    let mut ssh_server = if configured_net.is_some() {
        if let Some((port, ref auth_keys_path, ref host_key_path)) = ssh_cfg {
            start_ssh_unlock_server(
                port,
                auth_keys_path,
                host_key_path.as_deref(),
                debug,
                &logger,
            )
        } else {
            None
        }
    } else {
        None
    };

    #[cfg(all(feature = "luks2", feature = "net"))]
    let network_available = configured_net.is_some();
    #[cfg(all(feature = "luks2", not(feature = "net")))]
    let network_available = false;

    #[cfg(feature = "luks2")]
    let unlock_res = unlock_luks_mappings(
        &effective_luks_mappings,
        probe_opts,
        &params,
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
    );
    #[cfg(not(feature = "luks2"))]
    let unlock_res: io::Result<()> = if has_luks_mappings {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LUKS2 unlock requested, but rooster-init was built without the 'luks2' feature",
        ))
    } else {
        Ok(())
    };

    if unlock_res.is_err() || !has_zfs_unlock_target {
        #[cfg(feature = "ssh")]
        if let Some(mut srv) = ssh_server.take() {
            srv.finish_and_shutdown();
        }
        #[cfg(feature = "net")]
        if let Some(net) = configured_net.take() {
            net::teardown_network(&net, &logger);
        }
    }

    unlock_res?;

    if has_luks_mappings {
        let mut storage_cache = StorageScanCache::default();
        assemble_storage(&params, &mut loader, &mut storage_cache, &logger);
    }

    maybe_resume_from_hibernation(
        &params,
        probe_opts,
        &mut loader,
        &listener,
        timeout,
        &logger,
    );

    let root_mount_flags = if let Some(ref root_hash) = single_verity_hash {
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
        #[cfg(not(feature = "zfs"))]
        if zfs_active {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ZFS root requested, but rooster-init was built without the 'zfs' feature",
            ));
        }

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

        #[cfg(feature = "zfs")]
        let mounted_zfs = if mounted_gpt_verity.is_none()
            && let Some(ref target) = zfs_root_target
        {
            wait_for_zfs_members(&params, &mut loader, &listener, timeout, &logger);
            #[cfg(all(feature = "ssh", feature = "luks2"))]
            let zfs_vol_idx = effective_luks_mappings.len();
            #[cfg(all(feature = "ssh", not(feature = "luks2")))]
            let zfs_vol_idx = 0usize;
            let zfs_res = zfs::mount_zfs_root(
                target,
                &params,
                &config,
                #[cfg(feature = "ssh")]
                ssh_server.as_ref(),
                #[cfg(feature = "ssh")]
                zfs_vol_idx,
                &mut loader,
                &logger,
            );
            #[cfg(feature = "ssh")]
            if let Some(mut srv) = ssh_server.take() {
                srv.finish_and_shutdown();
            }
            #[cfg(feature = "net")]
            if let Some(net) = configured_net.take() {
                net::teardown_network(&net, &logger);
            }
            Some(zfs_res?)
        } else {
            None
        };
        #[cfg(not(feature = "zfs"))]
        let mounted_zfs: Option<libc::c_ulong> = None;

        if let Some(flags) = mounted_gpt_verity {
            flags
        } else if let Some(flags) = mounted_zfs {
            flags
        } else if let Some(ref probe) = gpt_auto_probe {
            if gpt_auto_is_luks {
                let mapped_spec = RootSpec::Path("/dev/mapper/root".to_string());
                let mapped_probe = discover_block_device(
                    &mapped_spec,
                    probe_opts,
                    &params,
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

            let probe = discover_block_device(
                &root_spec,
                probe_opts,
                &params,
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

            mount_root(&probe, &params, false, &mut loader, &logger)?
        }
    };

    #[cfg(feature = "selinux")]
    let _ = selinux::relabel_if_needed("/newroot", root_mount_flags, &params, debug, &logger);
    #[cfg(not(feature = "selinux"))]
    {
        let _ = root_mount_flags;
        if params.selinux_relabel == Some(true) {
            logger.warn(
                "SELinux relabeling requested, but rooster-init was built without the 'selinux' feature",
            );
        }
    }

    let init_args = vec![params.init.clone()];
    logger.debug(&format!("switching root to {}", params.init));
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
    fn resolve_effective_ssh_supports_luks_and_zfs_targets() {
        let cfg = InitConfig::default();
        assert_eq!(resolve_effective_ssh(&parse_cmdline(""), &cfg, false), None);
        assert_eq!(
            resolve_effective_ssh(&parse_cmdline("rd.ssh=1"), &cfg, false),
            None
        );
        assert_eq!(
            resolve_effective_ssh(&parse_cmdline("rd.ssh=1 root=ZFS=rpool/ROOT"), &cfg, true),
            Some((22, "/etc/rooster/authorized_keys".to_string(), None))
        );

        let mut cfg_enabled = InitConfig::default();
        cfg_enabled.ssh.enable = true;
        cfg_enabled.ssh.port = 2222;
        assert_eq!(
            resolve_effective_ssh(
                &parse_cmdline("rd.ssh=0 root=ZFS=rpool/ROOT"),
                &cfg_enabled,
                true
            ),
            None
        );
        assert_eq!(
            resolve_effective_ssh(&parse_cmdline("root=ZFS=rpool/ROOT"), &cfg_enabled, true),
            Some((2222, "/etc/rooster/authorized_keys".to_string(), None))
        );
        assert_eq!(
            resolve_effective_ssh(
                &parse_cmdline("rd.ssh.port=2200 root=ZFS=rpool/ROOT"),
                &cfg_enabled,
                true
            ),
            Some((2200, "/etc/rooster/authorized_keys".to_string(), None))
        );
    }
}
