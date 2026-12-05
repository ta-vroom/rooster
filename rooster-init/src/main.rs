mod blkid;
mod fs;
mod log;
mod modules;
mod switch_root;
mod syscall;
mod uevent;

use crate::blkid::{matches_root_spec, probe_block_device, DeviceProbe};
use crate::log::Logger;
use crate::modules::{KernelBackend, ModuleLoader};
use crate::uevent::{trigger_coldplug, UeventListener};
use rooster_common::cmdline::{parse_cmdline, BootParams, RootSpec};
use rooster_common::config::InitConfig;
use rooster_common::kmod::normalize_mod_name;
use std::collections::HashSet;
use std::fs as stdfs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

fn read_init_config() -> InitConfig {
    stdfs::read_to_string("/etc/rooster.init.json")
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn scan_existing_block_devices(spec: &RootSpec, logger: &Logger) -> Option<DeviceProbe> {
    let entries = stdfs::read_dir("/sys/class/block").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(probe) = probe_block_device(&name) {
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

fn discover_root(
    spec: &RootSpec,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> Option<DeviceProbe> {
    if let Some(found) = scan_existing_block_devices(spec, logger) {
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
                if ev.subsystem == "block" && (ev.action == "add" || ev.action == "change") {
                    if let Some(ref devname) = ev.devname {
                        let short = devname.rsplit('/').next().unwrap_or(devname);
                        if let Some(probe) = probe_block_device(short) {
                            if matches_root_spec(&probe, spec) {
                                return Some(probe);
                            }
                        }
                    }
                }
            }
            Ok(None) => {
                // Periodic fallback scan in case a device node appeared slightly after uevent.
                if let Some(found) = scan_existing_block_devices(spec, logger) {
                    return Some(found);
                }
            }
            Err(e) => {
                logger.warn(&format!("uevent poll error: {e}"));
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    scan_existing_block_devices(spec, logger)
}

fn mount_root(
    probe: &DeviceProbe,
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) -> io::Result<()> {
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

    // Ensure filesystem driver is loaded (best-effort if builtin).
    let _ = loader.load_module(fstype, Some(logger));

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

    let data = if data_opts.is_empty() {
        None
    } else {
        Some(data_opts.join(","))
    };

    let dev_str = probe.dev_path.to_string_lossy();
    logger.info(&format!(
        "mounting {} as {} ({}) onto /newroot",
        dev_str,
        fstype,
        if (flags & libc::MS_RDONLY as libc::c_ulong) != 0 {
            "ro"
        } else {
            "rw"
        }
    ));

    syscall::mount(
        Some(&dev_str),
        "/newroot",
        Some(fstype),
        flags,
        data.as_deref(),
    )
}

fn run() -> io::Result<()> {
    fs::mount_virtual_filesystems()?;

    let config = read_init_config();
    let cmdline_str = stdfs::read_to_string("/proc/cmdline").unwrap_or_default();
    let params = parse_cmdline(&cmdline_str);

    let debug = config.debug || params.debug;
    let logger = Logger::new(debug);
    logger.info("rooster-init starting");
    logger.debug(&format!("cmdline: {}", cmdline_str.trim()));

    let builtins: HashSet<String> = config
        .builtin_modules
        .iter()
        .map(|s| normalize_mod_name(s))
        .collect();

    let mut loader = ModuleLoader::from_dir(
        PathBuf::from("/usr/lib/modules"),
        builtins,
        params.blacklist.clone(),
        params.module_params.clone(),
        KernelBackend,
    );

    for m in &config.modules_force_load {
        if let Err(e) = loader.load_module(m, Some(&logger)) {
            logger.warn(&format!("force-load module '{m}' failed: {e}"));
        }
    }

    let listener = UeventListener::open()?;
    loader.scan_sysfs_modaliases(Path::new("/sys/devices"), Some(&logger));
    trigger_coldplug(Path::new("/sys"));

    if let Some(delay) = params.rootdelay {
        if delay > 0 {
            logger.info(&format!("sleeping rootdelay={delay}s"));
            thread::sleep(Duration::from_secs(delay));
        }
    }

    let root_spec = params.root.clone().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "no root= parameter provided on kernel command line",
        )
    })?;

    let timeout = Duration::from_secs(config.mount_timeout_secs.max(1));
    let probe =
        discover_root(&root_spec, &mut loader, &listener, timeout, &logger).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for root device ({root_spec:?})"),
            )
        })?;

    mount_root(&probe, &params, &mut loader, &logger)?;

    let init_args = vec![params.init.clone()];
    logger.info(&format!("switching root to {}", params.init));
    switch_root::switch_root("/newroot", &params.init, &init_args)
}

fn main() {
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
