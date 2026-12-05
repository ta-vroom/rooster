mod blkid;
mod dm;
mod fido2;
mod fs;
mod log;
mod luks2;
mod modules;
mod p256;
mod selinux;
mod switch_root;
mod syscall;
mod tpm2;
mod uevent;

use crate::blkid::{matches_root_spec, probe_block_device, DeviceProbe};
use crate::log::Logger;
use crate::modules::{KernelBackend, ModuleLoader};
use crate::uevent::{trigger_coldplug, UeventListener};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rooster_common::cmdline::{parse_cmdline, BootParams, LuksMapping, RootSpec};
use rooster_common::config::InitConfig;
use rooster_common::kmod::normalize_mod_name;
use std::collections::HashSet;
use std::fs::{self as stdfs, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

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

fn discover_block_device(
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
    )?;
    Ok(flags)
}

struct TermiosGuard {
    fd: i32,
    orig: libc::termios,
}

impl TermiosGuard {
    fn disable_echo(fd: i32) -> Option<Self> {
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return None;
        }
        let mut raw = orig;
        raw.c_lflag &= !(libc::ECHO as libc::tcflag_t);
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
            return None;
        }
        Some(Self { fd, orig })
    }
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

fn read_line_unbuffered<R: Read>(reader: &mut R) -> io::Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new(Vec::new());
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] != b'\r' {
                    buf.push(byte[0]);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let s = String::from_utf8_lossy(&buf).into_owned();
    Ok(Zeroizing::new(s))
}

fn read_passphrase(prompt: &str) -> io::Result<Zeroizing<String>> {
    if let Ok(mut console) = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/console")
    {
        let _guard = TermiosGuard::disable_echo(console.as_raw_fd());
        console.write_all(prompt.as_bytes())?;
        console.flush()?;
        let line = read_line_unbuffered(&mut console)?;
        let _ = console.write_all(b"\n");
        let _ = console.flush();
        return Ok(line);
    }

    let mut stdout = io::stdout();
    stdout.write_all(prompt.as_bytes())?;
    stdout.flush()?;
    let stdin = io::stdin();
    let _guard = TermiosGuard::disable_echo(stdin.as_raw_fd());
    let mut lock = stdin.lock();
    let line = read_line_unbuffered(&mut lock)?;
    let _ = stdout.write_all(b"\n");
    let _ = stdout.flush();
    Ok(line)
}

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
        "sha256_generic",
        "cryptd",
        "crypto_simd",
    ] {
        let _ = loader.load_module(mod_name, Some(logger));
    }
}

fn write_console_message(msg: &str) {
    if let Ok(mut console) = OpenOptions::new().write(true).open("/dev/console") {
        let _ = console.write_all(msg.as_bytes());
        let _ = console.flush();
        return;
    }
    let mut stdout = io::stdout();
    let _ = stdout.write_all(msg.as_bytes());
    let _ = stdout.flush();
}

fn load_tpm2_modules(loader: &mut ModuleLoader<KernelBackend>, logger: &Logger) {
    for mod_name in ["tpm", "tpm_tis_core", "tpm_tis", "tpm_crb"] {
        if let Err(e) = loader.load_module(mod_name, Some(logger)) {
            logger.debug(&format!(
                "module '{mod_name}' not loaded (may be built-in or absent): {e}"
            ));
        }
    }
}

fn load_fido2_modules(loader: &mut ModuleLoader<KernelBackend>, logger: &Logger) {
    for mod_name in [
        "hid",
        "usbhid",
        "hid_generic",
        "uhid",
        "xhci_pci",
        "xhci_hcd",
        "ehci_pci",
        "ehci_hcd",
        "ohci_pci",
        "uhci_hcd",
    ] {
        if let Err(e) = loader.load_module(mod_name, Some(logger)) {
            logger.debug(&format!(
                "module '{mod_name}' not loaded (may be built-in or absent): {e}"
            ));
        }
    }
}

fn find_tpm2_device(timeout: Duration) -> Option<PathBuf> {
    let deadline = Instant::now() + timeout;
    loop {
        for dev in ["/dev/tpmrm0", "/dev/tpm0"] {
            let p = Path::new(dev);
            if p.exists() {
                return Some(p.to_path_buf());
            }
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn try_unlock_with_secret(
    dev_file: &mut stdfs::File,
    header: &luks2::Luks2Header,
    mapping_name: &str,
    token_desc: &str,
    token_keyslots: &[String],
    secret: &[u8],
    logger: &Logger,
) -> Option<luks2::UnlockedVolume> {
    let b64_pass = Zeroizing::new(BASE64.encode(secret));
    let keyslots = if token_keyslots.is_empty() {
        None
    } else {
        Some(token_keyslots)
    };

    match luks2::unlock_luks2_with_keyslots(dev_file, header, b64_pass.as_bytes(), keyslots) {
        Ok(Some(vol)) => {
            logger.info(&format!(
                "unlocked LUKS2 volume {mapping_name} via {token_desc}"
            ));
            return Some(vol);
        }
        Ok(None) => {
            if let Ok(Some(vol)) =
                luks2::unlock_luks2_with_keyslots(dev_file, header, secret, keyslots)
            {
                logger.info(&format!(
                    "unlocked LUKS2 volume {mapping_name} via {token_desc}"
                ));
                return Some(vol);
            }
            logger.warn(&format!(
                "{token_desc} secret did not match LUKS2 keyslots for {mapping_name}"
            ));
        }
        Err(e) => {
            logger.warn(&format!(
                "{token_desc} keyslot unlock error for {mapping_name}: {e}"
            ));
        }
    }

    None
}

fn try_tpm2_unlock(
    dev_file: &mut stdfs::File,
    header: &luks2::Luks2Header,
    mapping: &LuksMapping,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) -> Option<luks2::UnlockedVolume> {
    let tokens = header.tpm2_tokens();
    if tokens.is_empty() {
        return None;
    }

    load_tpm2_modules(loader, logger);
    let Some(tpm_dev) = find_tpm2_device(Duration::from_secs(2)) else {
        logger.warn(&format!(
            "TPM2 token present for {} but no /dev/tpmrm0 or /dev/tpm0 device found",
            mapping.name
        ));
        return None;
    };

    for token in &tokens {
        let pin = if token.pin {
            match read_passphrase(&format!("Enter TPM2 PIN for {}: ", mapping.name)) {
                Ok(p) => Some(p),
                Err(e) => {
                    logger.warn(&format!("failed to read TPM2 PIN: {e}"));
                    continue;
                }
            }
        } else {
            None
        };

        let secret = match tpm2::unseal_token(&tpm_dev, token, pin.as_ref().map(|p| p.as_bytes())) {
            Ok(s) => s,
            Err(e) => {
                logger.warn(&format!(
                    "TPM2 unseal for {} (token {}) failed: {e}",
                    mapping.name, token.id
                ));
                continue;
            }
        };

        let token_desc = format!("TPM2 token {}", token.id);
        if let Some(vol) = try_unlock_with_secret(
            dev_file,
            header,
            &mapping.name,
            &token_desc,
            &token.keyslots,
            secret.as_slice(),
            logger,
        ) {
            return Some(vol);
        }
    }

    None
}

fn try_fido2_unlock(
    dev_file: &mut stdfs::File,
    header: &luks2::Luks2Header,
    mapping: &LuksMapping,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) -> Option<luks2::UnlockedVolume> {
    let tokens = header.fido2_tokens();
    if tokens.is_empty() {
        return None;
    }

    load_fido2_modules(loader, logger);
    let devices = fido2::find_fido2_devices(Duration::from_secs(2));
    if devices.is_empty() {
        logger.warn(&format!(
            "FIDO2 token present for {} but no FIDO2 hidraw device found",
            mapping.name
        ));
        return None;
    }

    for dev_path in &devices {
        for token in &tokens {
            let mut pin_cb = || read_passphrase(&format!("Enter FIDO2 PIN for {}: ", mapping.name));
            let mut touch_prompted = false;
            let mut touch_cb = || {
                if !touch_prompted {
                    touch_prompted = true;
                    write_console_message(&format!(
                        "Touch FIDO2 security key for {}...\n",
                        mapping.name
                    ));
                }
            };

            let secret = match fido2::unlock_token(dev_path, token, &mut pin_cb, &mut touch_cb) {
                Ok(s) => s,
                Err(e) => {
                    logger.warn(&format!(
                        "FIDO2 unlock for {} on {} (token {}) failed: {e}",
                        mapping.name,
                        dev_path.display(),
                        token.id
                    ));
                    continue;
                }
            };

            let token_desc = format!("FIDO2 token {}", token.id);
            if let Some(vol) = try_unlock_with_secret(
                dev_file,
                header,
                &mapping.name,
                &token_desc,
                &token.keyslots,
                secret.as_slice(),
                logger,
            ) {
                return Some(vol);
            }
        }
    }

    None
}

fn unlock_luks_mappings(
    mappings: &[LuksMapping],
    enable_tpm2: bool,
    enable_fido2: bool,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<()> {
    for mapping in mappings {
        logger.info(&format!(
            "waiting for encrypted device {:?} -> {}",
            mapping.device, mapping.name
        ));
        let probe = discover_block_device(&mapping.device, loader, listener, timeout, logger)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("timed out waiting for LUKS2 device ({:?})", mapping.device),
                )
            })?;

        let maj_min = probe.major_minor.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "missing major:minor for LUKS2 backing device {}",
                    probe.dev_path.display()
                ),
            )
        })?;

        let mut dev_file = stdfs::File::open(&probe.dev_path)?;
        let header = luks2::parse_luks2_header(&mut dev_file)?;
        logger.debug(&format!(
            "LUKS2 header on {}: uuid={} label={:?}",
            probe.dev_path.display(),
            header.uuid,
            header.label
        ));

        let mut unlocked = if enable_tpm2 {
            try_tpm2_unlock(&mut dev_file, &header, mapping, loader, logger)
        } else {
            None
        };

        if unlocked.is_none() && enable_fido2 {
            unlocked = try_fido2_unlock(&mut dev_file, &header, mapping, loader, logger);
        }

        if unlocked.is_none() {
            for attempt in 1..=3 {
                let prompt = format!(
                    "Enter passphrase for {} ({}): ",
                    mapping.name,
                    probe.dev_path.display()
                );
                let passphrase = read_passphrase(&prompt)?;
                match luks2::unlock_luks2(&mut dev_file, &header, passphrase.as_bytes())? {
                    Some(vol) => {
                        unlocked = Some(vol);
                        break;
                    }
                    None => {
                        logger.warn(&format!(
                            "incorrect passphrase for {} (attempt {attempt}/3)",
                            mapping.name
                        ));
                    }
                }
            }
        }

        let vol = unlocked.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("failed to unlock LUKS2 volume {}", mapping.name),
            )
        })?;

        load_dm_crypt_modules(&vol.cipher, loader, logger);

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

        let mapper_path = dm::activate_crypt_device(mapping, &probe.dev_path, maj_min, &vol)?;
        logger.info(&format!(
            "unlocked LUKS2 volume {} -> {}",
            probe.dev_path.display(),
            mapper_path.display()
        ));
    }
    Ok(())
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

    let timeout = Duration::from_secs(config.mount_timeout_secs.max(1));
    unlock_luks_mappings(
        &params.luks_mappings,
        params.luks_tpm2,
        params.luks_fido2,
        &mut loader,
        &listener,
        timeout,
        &logger,
    )?;

    let root_spec = params.root.clone().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "no root= parameter provided on kernel command line",
        )
    })?;

    let probe = discover_block_device(&root_spec, &mut loader, &listener, timeout, &logger)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("timed out waiting for root device ({root_spec:?})"),
            )
        })?;

    let root_mount_flags = mount_root(&probe, &params, &mut loader, &logger)?;
    let _ = selinux::relabel_if_needed("/newroot", root_mount_flags, &params, debug, &logger);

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
