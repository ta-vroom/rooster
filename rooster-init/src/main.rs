mod blkid;
mod dm;
mod ed25519;
mod fido2;
mod fs;
mod log;
mod luks2;
mod modules;
mod net;
mod p256;
mod selinux;
mod ssh;
mod switch_root;
mod syscall;
mod tpm2;
mod uevent;
mod verity;

use crate::blkid::{matches_root_spec, probe_block_device, DeviceProbe};
use crate::log::Logger;
use crate::modules::{KernelBackend, ModuleLoader};
use crate::ssh::{
    parse_authorized_keys, parse_openssh_private_key, HostKey, SshUnlockServer, UnlockOutcome,
};
use crate::uevent::{trigger_coldplug, UeventListener};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rooster_common::ab::{AbState, Slot, AB_STATE_SIZE};
use rooster_common::cmdline::{
    parse_cmdline, parse_ipv4, parse_ipv4_cidr, parse_root_spec, BootParams, IpConfig, LuksMapping,
    RootSpec,
};
use rooster_common::config::InitConfig;
use rooster_common::kmod::normalize_mod_name;
use std::collections::HashSet;
use std::fs::{self as stdfs, OpenOptions};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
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

    if force_ro {
        flags |= libc::MS_RDONLY as libc::c_ulong;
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

fn unlock_passphrase_with_ssh(
    dev_file: &mut stdfs::File,
    header: &luks2::Luks2Header,
    mapping: &LuksMapping,
    vol_idx: usize,
    prompt: &str,
    ssh_server: &SshUnlockServer,
    logger: &Logger,
) -> io::Result<Option<luks2::UnlockedVolume>> {
    ssh_server.set_active_volume(vol_idx, prompt.to_string());

    let mut console = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/console")
        .ok();
    let _guard = console
        .as_ref()
        .and_then(|c| TermiosGuard::disable_echo(c.as_raw_fd()));
    if let Some(ref mut c) = console {
        let _ = c.write_all(prompt.as_bytes());
        let _ = c.flush();
    }

    let mut console_buf = Zeroizing::new(Vec::<u8>::new());
    let mut attempts = 0usize;
    let max_attempts = 5usize;

    let result = loop {
        if attempts >= max_attempts {
            break None;
        }

        if let Some(attempt) = ssh_server.recv_attempt_timeout(Duration::from_millis(50)) {
            if attempt.volume_index != vol_idx {
                let _ = attempt.responder.send(UnlockOutcome::Done);
                continue;
            }
            attempts += 1;
            match luks2::unlock_luks2(dev_file, header, attempt.passphrase.as_bytes())? {
                Some(vol) => {
                    let _ = attempt.responder.send(UnlockOutcome::Unlocked);
                    if console.is_some() {
                        write_console_message("\n");
                    }
                    break Some(vol);
                }
                None => {
                    let _ = attempt.responder.send(UnlockOutcome::Incorrect);
                    logger.warn(&format!(
                        "incorrect SSH passphrase for {} (attempt {attempts}/{max_attempts})",
                        mapping.name
                    ));
                }
            }
            continue;
        }

        if let Some(ref mut c) = console {
            let mut pfd = libc::pollfd {
                fd: c.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
            if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let mut byte = [0u8; 1];
                match c.read(&mut byte) {
                    Ok(1) => match byte[0] {
                        b'\n' | b'\r' => {
                            let _ = c.write_all(b"\n");
                            let _ = c.flush();
                            let pass =
                                Zeroizing::new(String::from_utf8_lossy(&console_buf).into_owned());
                            console_buf.clear();
                            attempts += 1;
                            match luks2::unlock_luks2(dev_file, header, pass.as_bytes())? {
                                Some(vol) => break Some(vol),
                                None => {
                                    logger.warn(&format!(
                                        "incorrect passphrase for {} (attempt {attempts}/{max_attempts})",
                                        mapping.name
                                    ));
                                    if attempts < max_attempts {
                                        let _ = c.write_all(prompt.as_bytes());
                                        let _ = c.flush();
                                    }
                                }
                            }
                        }
                        0x08 | 0x7f => {
                            console_buf.pop();
                        }
                        b => {
                            if console_buf.len() < 1024 {
                                console_buf.push(b);
                            }
                        }
                    },
                    Ok(0) => {
                        console = None;
                    }
                    _ => {}
                }
            }
        } else {
            thread::sleep(Duration::from_millis(50));
        }
    };

    ssh_server.clear_active_volume();
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn unlock_luks_mappings(
    mappings: &[LuksMapping],
    enable_tpm2: bool,
    enable_fido2: bool,
    ssh_server: Option<&SshUnlockServer>,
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
            let prompt = format!(
                "Enter passphrase for {} ({}): ",
                mapping.name,
                probe.dev_path.display()
            );
            if let Some(srv) = ssh_server {
                unlocked = unlock_passphrase_with_ssh(
                    &mut dev_file,
                    &header,
                    mapping,
                    vol_idx,
                    &prompt,
                    srv,
                    logger,
                )?;
            } else {
                for attempt in 1..=3 {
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
        }

        let vol = unlocked.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("failed to unlock LUKS2 volume {}", mapping.name),
            )
        })?;

        load_dm_crypt_modules(&vol.cipher, loader, logger);
        wait_for_dm_control()?;

        let mapper_path = dm::activate_crypt_device(mapping, &probe.dev_path, maj_min, &vol)?;
        logger.info(&format!(
            "unlocked LUKS2 volume {} -> {}",
            probe.dev_path.display(),
            mapper_path.display()
        ));
    }
    Ok(())
}

fn resolve_effective_ssh(
    params: &BootParams,
    config: &InitConfig,
) -> Option<(u16, String, Option<String>)> {
    let enabled = params.ssh_enabled.unwrap_or(config.ssh.enable);
    if !enabled || params.luks_mappings.is_empty() {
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

    if !config.network.dhcp {
        if let Some(ref static_ip) = config.network.static_ip {
            if let Some((address, prefix_len)) = parse_ipv4_cidr(static_ip) {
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
        }
    }

    Some(IpConfig::Dhcp {
        interface: config.network.interface.clone(),
    })
}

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
                    "failed to load SSH host key {hk_path} ({e}); generating ephemeral Ed25519 host key"
                ));
                HostKey::generate_ephemeral_ed25519().ok()?
            }
        }
    } else {
        HostKey::generate_ephemeral_ed25519().ok()?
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

fn verify_mounted_init(init_path: &str) -> io::Result<()> {
    let rel = init_path.trim_start_matches('/');
    let mut candidate = Path::new("/newroot").join(rel);

    if let Ok(meta) = stdfs::symlink_metadata(&candidate) {
        if meta.file_type().is_symlink() {
            if let Ok(target) = stdfs::read_link(&candidate) {
                if target.is_absolute() {
                    let target_rel = target.to_string_lossy().trim_start_matches('/').to_string();
                    candidate = Path::new("/newroot").join(target_rel);
                }
            }
        }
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

fn write_runtime_marker(slot: Option<Slot>, verity_dev: Option<&Path>) {
    if stdfs::create_dir_all("/run/rooster").is_err() {
        return;
    }
    if let Some(s) = slot {
        let _ = stdfs::write("/run/rooster/slot", format!("{}\n", s.as_str()));
    }
    if let Some(v) = verity_dev {
        let _ = stdfs::write("/run/rooster/verity", format!("{}\n", v.display()));
    }
}

fn merge_verity_options(config_opts: &[String], cmdline_opts: &[String]) -> Vec<String> {
    let mut merged = Vec::new();
    for opt in config_opts.iter().chain(cmdline_opts.iter()) {
        if !merged.iter().any(|existing| existing == opt) {
            merged.push(opt.clone());
        }
    }
    merged
}

#[allow(clippy::too_many_arguments)]
fn activate_verity_and_mount(
    verity_name: &str,
    data_spec: &RootSpec,
    hash_spec: &RootSpec,
    root_hash_raw: &str,
    hash_offset: u64,
    verity_options: &[String],
    params: &BootParams,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> io::Result<(PathBuf, libc::c_ulong)> {
    let data_probe = discover_block_device(data_spec, loader, listener, timeout, logger)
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
        discover_block_device(hash_spec, loader, listener, timeout, logger).ok_or_else(|| {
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

    let (mapper_path, dm_node_name) = dm::activate_verity_device(
        verity_name,
        data_maj_min,
        hash_maj_min,
        &sb,
        hash_start_block,
        &root_hash,
        verity_options,
    )?;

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

fn slot_hash_offset(slot: Slot, params: &BootParams, config: &InitConfig) -> Option<u64> {
    let slot_cfg = match slot {
        Slot::A => config.ab.slot_a.hash_offset,
        Slot::B => config.ab.slot_b.hash_offset,
    };
    slot_cfg
        .or(params.verity.hash_offset)
        .or(config.verity.hash_offset)
}

fn read_ab_state_from_device(
    spec: &RootSpec,
    loader: &mut ModuleLoader<KernelBackend>,
    listener: &UeventListener,
    timeout: Duration,
    logger: &Logger,
) -> Option<(PathBuf, AbState)> {
    let probe = discover_block_device(spec, loader, listener, timeout, logger)?;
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

fn mount_ab_root(
    params: &BootParams,
    config: &InitConfig,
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
        if let Some((path, state)) =
            read_ab_state_from_device(&state_spec, loader, listener, timeout, logger)
        {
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

    let base_verity_name = params.verity.name.as_deref().unwrap_or(&config.verity.name);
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
            let hash_offset_opt = slot_hash_offset(slot, params, config);
            let hash_spec =
                slot_hash_spec(slot, &data_spec, hash_offset_opt.is_some(), params, config);
            let verity_name = format!("{base_verity_name}_{}", slot.as_str());

            match activate_verity_and_mount(
                &verity_name,
                &data_spec,
                &hash_spec,
                &root_hash,
                hash_offset_opt.unwrap_or(0),
                &verity_options,
                params,
                loader,
                listener,
                timeout,
                logger,
            ) {
                Ok((mapper_path, flags)) => {
                    write_runtime_marker(Some(slot), Some(&mapper_path));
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
        } else {
            let attempt = (|| -> io::Result<libc::c_ulong> {
                let probe = discover_block_device(&data_spec, loader, listener, timeout, logger)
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
                    write_runtime_marker(Some(slot), None);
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

fn mount_single_verity_root(
    root_hash: &str,
    params: &BootParams,
    config: &InitConfig,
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

    let verity_options = merge_verity_options(&config.verity.options, &params.verity.options);
    let (mapper_path, flags) = activate_verity_and_mount(
        verity_name,
        &data_spec,
        &hash_spec,
        root_hash,
        hash_offset_opt.unwrap_or(0),
        &verity_options,
        params,
        loader,
        listener,
        timeout,
        logger,
    )?;

    write_runtime_marker(None, Some(&mapper_path));
    Ok(flags)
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

    let ssh_cfg = resolve_effective_ssh(&params, &config);
    let net_cfg = resolve_effective_network(&params, &config, ssh_cfg.is_some());

    let configured_net = if let Some(ref ip_cfg) = net_cfg {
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

    let unlock_res = unlock_luks_mappings(
        &params.luks_mappings,
        params.luks_tpm2,
        params.luks_fido2,
        ssh_server.as_ref(),
        &mut loader,
        &listener,
        timeout,
        &logger,
    );

    if let Some(ref mut srv) = ssh_server {
        srv.finish_and_shutdown();
    }
    if let Some(ref net) = configured_net {
        net::teardown_network(net, &logger);
    }

    unlock_res?;

    let root_mount_flags = if is_ab_mode_active(&params, &config) {
        mount_ab_root(&params, &config, &mut loader, &listener, timeout, &logger)?
    } else if params.verity.enabled != Some(false)
        && (params.verity.root_hash.is_some() || config.verity.root_hash.is_some())
    {
        let root_hash = params
            .verity
            .root_hash
            .clone()
            .or_else(|| config.verity.root_hash.clone())
            .unwrap();
        mount_single_verity_root(
            &root_hash,
            &params,
            &config,
            &mut loader,
            &listener,
            timeout,
            &logger,
        )?
    } else {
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

        mount_root(&probe, &params, false, &mut loader, &logger)?
    };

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
