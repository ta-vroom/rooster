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
use crate::blkid::{DeviceProbe, ProbeOpts, matches_root_spec, probe_block_device_for_spec};
use crate::log::Logger;
use crate::modules::{KernelBackend, ModuleLoader};
#[cfg(feature = "ssh")]
use crate::ssh::{HostKey, SshUnlockServer, parse_authorized_keys, parse_openssh_private_key};
use crate::uevent::UeventListener;
#[cfg(feature = "ab")]
use rooster_common::ab::{AB_STATE_SIZE, AbState, Slot};
#[cfg(any(feature = "verity", feature = "ab"))]
use rooster_common::cmdline::parse_root_spec;
use rooster_common::cmdline::{BootParams, IpConfig, RootSpec, parse_cmdline};
#[cfg(feature = "luks2")]
use rooster_common::cmdline::{KeyfileSource, LuksHeaderSource, LuksMapping};
#[cfg(feature = "net")]
use rooster_common::cmdline::{parse_ipv4, parse_ipv4_cidr};
use rooster_common::config::InitConfig;
use rooster_common::features::{INIT_FEATURES_PREFIX, INIT_FEATURES_SUFFIX};
use std::fs as stdfs;
#[cfg(any(feature = "luks2", feature = "ab"))]
use std::fs::OpenOptions;
use std::io;
#[cfg(any(feature = "luks2", feature = "verity", feature = "ab"))]
use std::io::Read;
#[cfg(any(feature = "luks2", feature = "ab"))]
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
    #[cfg(feature = "ab")]
    "ab",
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

fn read_init_config() -> InitConfig {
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

    for name in parts.into_iter().chain(disks) {
        if let Some(probe) = probe_block_device_for_spec(&name, spec, probe_opts) {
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

fn assemble_storage(
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) -> bool {
    #[cfg(not(any(feature = "mdraid", feature = "lvm")))]
    {
        let _ = (params, loader, logger);
        false
    }
    #[cfg(any(feature = "mdraid", feature = "lvm"))]
    {
        let mut changed = false;
        #[cfg(feature = "mdraid")]
        if params.md_enabled && mdraid::assemble_mdraid(params, loader, logger) > 0 {
            changed = true;
        }
        #[cfg(feature = "lvm")]
        if params.lvm_enabled && lvm::assemble_lvm(params, loader, logger) > 0 {
            changed = true;
        }
        changed
    }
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
    if assemble_storage(params, loader, logger)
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
                if let Some(ref modalias) = ev.modalias {
                    loader.load_by_modalias(modalias, Some(logger));
                }
                if ev.subsystem == "block"
                    && (ev.action == "add" || ev.action == "change")
                    && let Some(ref devname) = ev.devname
                {
                    let short = devname.rsplit('/').next().unwrap_or(devname);
                    if let Some(probe) = probe_block_device_for_spec(short, spec, probe_opts)
                        && matches_root_spec(&probe, spec)
                    {
                        return Some(probe);
                    }
                    if assemble_storage(params, loader, logger)
                        && let Some(found) = scan_existing_block_devices(spec, probe_opts, logger)
                    {
                        return Some(found);
                    }
                }
            }
            Ok(None) => {
                // Periodic fallback scan in case a device node appeared slightly after uevent.
                let _ = assemble_storage(params, loader, logger);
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

    let _ = assemble_storage(params, loader, logger);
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
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let poll_ms = remaining.as_millis().min(200) as i32;
        match listener.poll_event(poll_ms) {
            Ok(Some(ev)) => {
                if let Some(ref modalias) = ev.modalias {
                    loader.load_by_modalias(modalias, Some(logger));
                }
                if ev.subsystem == "block" {
                    let _ = assemble_storage(params, loader, logger);
                    if any_zfs_member_present() {
                        return;
                    }
                }
            }
            Ok(None) => {
                let _ = assemble_storage(params, loader, logger);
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

    for alias in ["crypto-skcipher", "crypto-cryptd", "crypto-gf128mul"] {
        loader.load_by_modalias(alias, Some(logger));
    }

    for mod_name in [
        "xts",
        "aes_generic",
        "aesni_intel",
        "cbc",
        "essiv",
        "sha1_generic",
        "sha256_generic",
        "sha512_generic",
        "cryptd",
        "crypto_simd",
    ] {
        let _ = loader.load_module(mod_name, Some(logger));
    }
}

#[cfg(any(feature = "luks2", feature = "verity", feature = "lvm"))]
fn wait_for_dm_control() -> io::Result<()> {
    let ctrl_path = Path::new("/dev/mapper/control");
    let ctrl_deadline = Instant::now() + Duration::from_secs(2);
    while !ctrl_path.exists() {
        if Instant::now() >= ctrl_deadline {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "/dev/mapper/control not found (is dm-mod loaded or built in?)",
            ));
        }
        thread::sleep(Duration::from_millis(25));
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

#[cfg(any(feature = "verity", feature = "ab"))]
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

#[cfg(any(feature = "verity", feature = "ab"))]
fn write_runtime_marker(slot: Option<&str>, verity_dev: Option<&Path>) {
    if stdfs::create_dir_all("/run/rooster").is_err() {
        return;
    }
    if let Some(s) = slot {
        let _ = stdfs::write("/run/rooster/slot", format!("{s}\n"));
    }
    if let Some(v) = verity_dev {
        let _ = stdfs::write("/run/rooster/verity", format!("{}\n", v.display()));
    }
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
    root_hash_sig_spec: Option<&str>,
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

    let (key_desc, added_key_id) = if let Some(sig_spec) = root_hash_sig_spec {
        let sig = verity::resolve_root_hash_sig(sig_spec)?;
        let (desc, key_id) = verity::load_verity_sig_key(verity_name, &sig)?;
        logger.debug(&format!(
            "prepared dm-verity root hash signature key '{desc}' (temporary_id={key_id:?})"
        ));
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

fn is_ab_mode_active(params: &BootParams, config: &InitConfig) -> bool {
    if params.ab.enabled == Some(true) {
        return true;
    }
    if params.ab.enabled == Some(false) {
        return false;
    }
    config.ab.enable
        || params.ab.slot.is_some()
        || params.ab.state_device.is_some()
        || params.ab.slot_a_data.is_some()
        || params.ab.slot_b_data.is_some()
}

#[cfg(feature = "ab")]
fn slot_data_spec(slot: Slot, params: &BootParams, config: &InitConfig) -> RootSpec {
    let cmdline_spec = match slot {
        Slot::A => params.ab.slot_a_data.as_ref(),
        Slot::B => params.ab.slot_b_data.as_ref(),
    };
    if let Some(spec) = cmdline_spec {
        return spec.clone();
    }
    let cfg_str = match slot {
        Slot::A => config.ab.slot_a.data_device.as_deref(),
        Slot::B => config.ab.slot_b.data_device.as_deref(),
    };
    if let Some(spec) = cfg_str.and_then(parse_root_spec) {
        return spec;
    }
    RootSpec::PartLabel(format!("root_{}", slot.as_str()))
}

#[cfg(feature = "ab")]
fn slot_root_hash(slot: Slot, params: &BootParams, config: &InitConfig) -> Option<String> {
    if params.verity.enabled == Some(false) {
        return None;
    }
    let cmdline_hash = match slot {
        Slot::A => params.ab.slot_a_roothash.as_ref(),
        Slot::B => params.ab.slot_b_roothash.as_ref(),
    };
    if let Some(h) = cmdline_hash {
        return Some(h.clone());
    }
    let cfg_hash = match slot {
        Slot::A => config.ab.slot_a.root_hash.as_ref(),
        Slot::B => config.ab.slot_b.root_hash.as_ref(),
    };
    if let Some(h) = cfg_hash {
        return Some(h.clone());
    }
    params
        .verity
        .root_hash
        .clone()
        .or_else(|| config.verity.root_hash.clone())
}

#[cfg(all(feature = "ab", feature = "verity"))]
fn slot_hash_spec(
    slot: Slot,
    data_spec: &RootSpec,
    has_hash_offset: bool,
    params: &BootParams,
    config: &InitConfig,
) -> RootSpec {
    let cmdline_spec = match slot {
        Slot::A => params.ab.slot_a_hash.as_ref(),
        Slot::B => params.ab.slot_b_hash.as_ref(),
    };
    if let Some(spec) = cmdline_spec {
        return spec.clone();
    }
    let cfg_str = match slot {
        Slot::A => config.ab.slot_a.hash_device.as_deref(),
        Slot::B => config.ab.slot_b.hash_device.as_deref(),
    };
    if let Some(spec) = cfg_str.and_then(parse_root_spec) {
        return spec;
    }
    if let Some(ref spec) = params.verity.hash_device {
        return spec.clone();
    }
    if let Some(spec) = config
        .verity
        .hash_device
        .as_deref()
        .and_then(parse_root_spec)
    {
        return spec;
    }
    if has_hash_offset {
        return data_spec.clone();
    }
    RootSpec::PartLabel(format!("verity_{}", slot.as_str()))
}

#[cfg(all(feature = "ab", feature = "verity"))]
fn slot_hash_offset(slot: Slot, params: &BootParams, config: &InitConfig) -> Option<u64> {
    let slot_cfg = match slot {
        Slot::A => config.ab.slot_a.hash_offset,
        Slot::B => config.ab.slot_b.hash_offset,
    };
    slot_cfg
        .or(params.verity.hash_offset)
        .or(config.verity.hash_offset)
}

#[cfg(all(feature = "ab", feature = "verity"))]
fn slot_root_hash_sig(slot: Slot, params: &BootParams, config: &InitConfig) -> Option<String> {
    let cmdline_sig = match slot {
        Slot::A => params.ab.slot_a_roothash_sig.as_ref(),
        Slot::B => params.ab.slot_b_roothash_sig.as_ref(),
    };
    if let Some(sig) = cmdline_sig {
        return Some(sig.clone());
    }
    let cfg_sig = match slot {
        Slot::A => config.ab.slot_a.root_hash_sig.as_ref(),
        Slot::B => config.ab.slot_b.root_hash_sig.as_ref(),
    };
    if let Some(sig) = cfg_sig {
        return Some(sig.clone());
    }
    params
        .verity
        .root_hash_sig
        .clone()
        .or_else(|| config.verity.root_hash_sig.clone())
}

#[cfg(feature = "ab")]
fn read_ab_state_from_device(
    spec: &RootSpec,
    probe_opts: ProbeOpts,
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> Option<(PathBuf, AbState)> {
    let probe = discover_block_device(spec, probe_opts, params, loader, listener, timeout, logger)?;
    let mut file = match stdfs::File::open(&probe.dev_path) {
        Ok(f) => f,
        Err(e) => {
            logger.warn(&format!(
                "failed to open A/B state device {}: {e}",
                probe.dev_path.display()
            ));
            return None;
        }
    };
    let mut buf = [0u8; AB_STATE_SIZE];
    if let Err(e) = file.read_exact(&mut buf) {
        logger.warn(&format!(
            "failed to read A/B state from {}: {e}",
            probe.dev_path.display()
        ));
        return None;
    }
    match AbState::from_bytes(&buf) {
        Ok(state) => Some((probe.dev_path, state)),
        Err(e) => {
            logger.warn(&format!(
                "invalid A/B state on {}: {e}",
                probe.dev_path.display()
            ));
            None
        }
    }
}

#[cfg(feature = "ab")]
fn write_ab_state_to_device(path: &Path, state: &AbState, logger: &Logger) {
    match OpenOptions::new().write(true).open(path) {
        Ok(mut f) => {
            if let Err(e) = f.write_all(&state.to_bytes()).and_then(|()| f.sync_all()) {
                logger.warn(&format!(
                    "failed to update A/B state on {}: {e}",
                    path.display()
                ));
            }
        }
        Err(e) => {
            logger.warn(&format!(
                "failed to open A/B state {} for write: {e}",
                path.display()
            ));
        }
    }
}

#[cfg(feature = "ab")]
fn mount_ab_root(
    params: &BootParams,
    config: &InitConfig,
    probe_opts: ProbeOpts,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<libc::c_ulong> {
    let fallback = params.ab.fallback.unwrap_or(config.ab.fallback);
    let default_slot = Slot::parse(&config.ab.default_slot).unwrap_or(Slot::A);

    let mut state_ctx: Option<(PathBuf, AbState)> = None;
    let candidates = if let Some(explicit_slot) = params.ab.slot {
        let mut list = vec![explicit_slot];
        if fallback {
            list.push(explicit_slot.other());
        }
        list
    } else if let Some(state_spec) = params
        .ab
        .state_device
        .clone()
        .or_else(|| config.ab.state_device.as_deref().and_then(parse_root_spec))
    {
        if let Some((path, state)) = read_ab_state_from_device(
            &state_spec,
            probe_opts,
            params,
            loader,
            listener,
            timeout,
            logger,
        ) {
            let mut list = state.candidate_order(fallback);
            if list.is_empty() {
                logger.warn("no bootable slots marked in A/B state; falling back to default slot");
                list.push(default_slot);
                if fallback {
                    list.push(default_slot.other());
                }
            }
            state_ctx = Some((path, state));
            list
        } else {
            let mut list = vec![default_slot];
            if fallback {
                list.push(default_slot.other());
            }
            list
        }
    } else {
        let mut list = vec![default_slot];
        if fallback {
            list.push(default_slot.other());
        }
        list
    };

    #[cfg(feature = "verity")]
    let base_verity_name = params.verity.name.as_deref().unwrap_or(&config.verity.name);
    #[cfg(feature = "verity")]
    let verity_options = merge_verity_options(&config.verity.options, &params.verity.options);

    let mut last_err: Option<io::Error> = None;
    for slot in candidates {
        logger.info(&format!("attempting A/B slot '{}'", slot.as_str()));

        if let Some((ref state_path, ref mut state)) = state_ctx {
            let prev_active = state.active_slot;
            let consumed = state.consume_try(slot);
            if consumed || prev_active != state.active_slot {
                write_ab_state_to_device(state_path, state, logger);
            }
        }

        let data_spec = slot_data_spec(slot, params, config);
        if let Some(root_hash) = slot_root_hash(slot, params, config) {
            #[cfg(feature = "verity")]
            {
                let hash_offset_opt = slot_hash_offset(slot, params, config);
                let hash_spec =
                    slot_hash_spec(slot, &data_spec, hash_offset_opt.is_some(), params, config);
                let root_hash_sig = slot_root_hash_sig(slot, params, config);
                let verity_name = format!("{base_verity_name}_{}", slot.as_str());

                match activate_verity_and_mount(
                    &verity_name,
                    &data_spec,
                    &hash_spec,
                    &root_hash,
                    root_hash_sig.as_deref(),
                    hash_offset_opt.unwrap_or(0),
                    &verity_options,
                    probe_opts,
                    params,
                    loader,
                    listener,
                    timeout,
                    logger,
                ) {
                    Ok((mapper_path, flags)) => {
                        write_runtime_marker(Some(slot.as_str()), Some(&mapper_path));
                        logger.info(&format!(
                            "selected A/B slot '{}' with dm-verity {}",
                            slot.as_str(),
                            mapper_path.display()
                        ));
                        return Ok(flags);
                    }
                    Err(e) => {
                        logger.warn(&format!("A/B slot '{}' failed: {e}", slot.as_str()));
                        last_err = Some(e);
                    }
                }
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
            let attempt = (|| -> io::Result<libc::c_ulong> {
                let probe = discover_block_device(
                    &data_spec, probe_opts, params, loader, listener, timeout, logger,
                )
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "timed out waiting for slot '{}' root device ({data_spec:?})",
                            slot.as_str()
                        ),
                    )
                })?;
                let flags = mount_root(&probe, params, false, loader, logger)?;
                verify_mounted_init(&params.init)?;
                Ok(flags)
            })();

            match attempt {
                Ok(flags) => {
                    write_runtime_marker(Some(slot.as_str()), None);
                    logger.info(&format!("selected A/B slot '{}'", slot.as_str()));
                    return Ok(flags);
                }
                Err(e) => {
                    let _ = syscall::umount2("/newroot", libc::MNT_DETACH);
                    logger.warn(&format!("A/B slot '{}' failed: {e}", slot.as_str()));
                    last_err = Some(e);
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "all A/B rootfs slots failed to mount",
        )
    }))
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

    let data_spec = params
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
                other => Some(other.clone()),
            })
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "dm-verity root hash provided without verity data device (pass systemd.verity_root_data= or root=)",
            )
        })?;

    let hash_offset_opt = params.verity.hash_offset.or(config.verity.hash_offset);
    let hash_spec = params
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
        .or_else(|| hash_offset_opt.map(|_| data_spec.clone()))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "dm-verity requires a hash device (pass systemd.verity_root_hash= or hash-offset=)",
            )
        })?;

    let root_hash_sig = params
        .verity
        .root_hash_sig
        .clone()
        .or_else(|| config.verity.root_hash_sig.clone());
    let verity_options = merge_verity_options(&config.verity.options, &params.verity.options);
    let (mapper_path, flags) = activate_verity_and_mount(
        verity_name,
        &data_spec,
        &hash_spec,
        root_hash,
        root_hash_sig.as_deref(),
        hash_offset_opt.unwrap_or(0),
        &verity_options,
        probe_opts,
        params,
        loader,
        listener,
        timeout,
        logger,
    )?;

    write_runtime_marker(None, Some(&mapper_path));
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

    #[cfg(not(feature = "ab"))]
    if is_ab_mode_active(&params, &config) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "A/B slot selection requested, but rooster-init was built without the 'ab' feature",
        ));
    }

    let single_verity_hash = if params.verity.enabled != Some(false) {
        params
            .verity
            .root_hash
            .clone()
            .or_else(|| config.verity.root_hash.clone())
    } else {
        None
    };

    #[cfg(feature = "ab")]
    let ab_active = is_ab_mode_active(&params, &config);
    #[cfg(not(feature = "ab"))]
    let ab_active = false;

    let zfs_active = params.zfs_enabled
        && (matches!(params.root, Some(RootSpec::Zfs(_)))
            || params.rootfstype.as_deref() == Some("zfs")
            || config.zfs.enable);

    let gpt_auto_needed = !ab_active
        && single_verity_hash.is_none()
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

    let gpt_root_force_ro = gpt_auto_probe
        .as_ref()
        .is_some_and(|p| (p.gpt_flags & blkid::GPT_FLAG_READ_ONLY) != 0);
    let gpt_auto_is_luks = params.luks_mappings.is_empty()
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
    let zfs_root_target = if !ab_active && single_verity_hash.is_none() {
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
        assemble_storage(&params, &mut loader, &logger);
    }

    maybe_resume_from_hibernation(
        &params,
        probe_opts,
        &mut loader,
        &listener,
        timeout,
        &logger,
    );

    let root_mount_flags = if ab_active {
        #[cfg(feature = "ab")]
        {
            mount_ab_root(
                &params,
                &config,
                probe_opts,
                &mut loader,
                &listener,
                timeout,
                &logger,
            )?
        }
        #[cfg(not(feature = "ab"))]
        {
            unreachable!()
        }
    } else if let Some(ref root_hash) = single_verity_hash {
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

        #[cfg(feature = "zfs")]
        let mounted_zfs = if let Some(ref target) = zfs_root_target {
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

        if let Some(flags) = mounted_zfs {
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
        let logger = Logger::new(true);
        logger.error(&format!("boot failed: {e}"));
        if std::process::id() == 1 {
            // Avoid instant kernel panic so error output remains readable on console.
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        } else {
            std::process::exit(1);
        }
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
