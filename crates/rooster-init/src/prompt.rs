#[cfg(feature = "clevis")]
use crate::clevis;
#[cfg(feature = "fido2")]
use crate::fido2::{self, Fido2UnlockResult, PrecheckResult};
#[cfg(feature = "luks2")]
use crate::log::Logger;
#[cfg(feature = "luks2")]
use crate::luks2;
#[cfg(feature = "luks2")]
use crate::modules::{KernelBackend, ModuleLoader};
#[cfg(all(feature = "luks2", feature = "ssh"))]
use crate::ssh::{SshUnlockServer, UnlockOutcome};
#[cfg(feature = "tpm2")]
use crate::tpm2;
#[cfg(any(feature = "tpm2", feature = "fido2"))]
use base64::Engine;
#[cfg(any(feature = "tpm2", feature = "fido2"))]
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(feature = "luks2")]
use rooster_common::cmdline::LuksMapping;
#[cfg(any(feature = "luks2", test))]
use std::fs as stdfs;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
#[cfg(feature = "clevis")]
use std::io::{Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(feature = "luks2")]
use std::path::Path;
#[cfg(feature = "tpm2")]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "luks2")]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
#[cfg(any(feature = "luks2", test))]
use std::thread;
#[cfg(any(feature = "luks2", test))]
use std::time::Duration;
#[cfg(feature = "tpm2")]
use std::time::Instant;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct CancelToken {
    flag: Arc<AtomicBool>,
    wake_fd: Option<Arc<OwnedFd>>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelToken {
    pub fn new() -> Self {
        let raw_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        let wake_fd = if raw_efd >= 0 {
            Some(Arc::new(unsafe { OwnedFd::from_raw_fd(raw_efd) }))
        } else {
            None
        };
        Self {
            flag: Arc::new(AtomicBool::new(false)),
            wake_fd,
        }
    }

    pub fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
        if let Some(ref fd) = self.wake_fd {
            let val: u64 = 1;
            let _ = unsafe { libc::write(fd.as_raw_fd(), (&val as *const u64).cast(), 8) };
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    fn wake_raw_fd(&self) -> Option<libc::c_int> {
        self.wake_fd.as_ref().map(|fd| fd.as_raw_fd())
    }

    fn wait_cancelled(&self) {
        if let Some(wfd) = self.wake_raw_fd() {
            while !self.is_cancelled() {
                let mut pfd = libc::pollfd {
                    fd: wfd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let _ = unsafe { libc::poll(&mut pfd, 1, 200) };
            }
        } else {
            while !self.is_cancelled() {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    #[cfg(feature = "fido2")]
    pub fn as_arc(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.flag)
    }
}

#[derive(Debug)]
pub enum PromptInput {
    Line(Zeroizing<String>),
    Cancelled,
    Aborted,
    Eof,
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

pub fn read_line_cancellable<F: Read + Write + AsRawFd>(
    stream: &mut F,
    prompt: &str,
    disable_echo: bool,
    cancel: &CancelToken,
) -> io::Result<PromptInput> {
    if cancel.is_cancelled() {
        return Ok(PromptInput::Cancelled);
    }

    let _guard = if disable_echo {
        TermiosGuard::disable_echo(stream.as_raw_fd())
    } else {
        None
    };

    if !prompt.is_empty() {
        stream.write_all(prompt.as_bytes())?;
        stream.flush()?;
    }

    let mut buf = Zeroizing::new(Vec::<u8>::new());
    loop {
        if cancel.is_cancelled() {
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
            return Ok(PromptInput::Cancelled);
        }

        let (rc, stream_revents) = if let Some(wfd) = cancel.wake_raw_fd() {
            let mut pfds = [
                libc::pollfd {
                    fd: stream.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: wfd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 200) };
            (rc, pfds[0].revents)
        } else {
            let mut pfd = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
            (rc, pfd.revents)
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        if cancel.is_cancelled() {
            let _ = stream.write_all(b"\n");
            let _ = stream.flush();
            return Ok(PromptInput::Cancelled);
        }

        if rc == 0 || (stream_revents & (libc::POLLIN | libc::POLLHUP)) == 0 {
            continue;
        }

        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => {
                let _ = stream.write_all(b"\n");
                let _ = stream.flush();
                return Ok(PromptInput::Eof);
            }
            Ok(_) => match byte[0] {
                b'\n' | b'\r' => {
                    let _ = stream.write_all(b"\n");
                    let _ = stream.flush();
                    let s = String::from_utf8_lossy(&buf).into_owned();
                    return Ok(PromptInput::Line(Zeroizing::new(s)));
                }
                0x08 | 0x7f => {
                    buf.pop();
                }
                0x03 | 0x04 | 0x1b => {
                    let _ = stream.write_all(b"\n");
                    let _ = stream.flush();
                    return Ok(PromptInput::Aborted);
                }
                b => {
                    if buf.len() < 1024 {
                        buf.push(b);
                    }
                }
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

struct StdinStdout<'a> {
    stdin: io::StdinLock<'a>,
    stdout: io::StdoutLock<'a>,
}

impl Read for StdinStdout<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stdin.read(buf)
    }
}

impl Write for StdinStdout<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stdout.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stdout.flush()
    }
}

impl AsRawFd for StdinStdout<'_> {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.stdin.as_raw_fd()
    }
}

pub fn read_console_line_cancellable(
    prompt: &str,
    cancel: &CancelToken,
) -> io::Result<PromptInput> {
    if let Ok(mut console) = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/console")
    {
        return read_line_cancellable(&mut console, prompt, true, cancel);
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut rw = StdinStdout {
        stdin: stdin.lock(),
        stdout: stdout.lock(),
    };
    read_line_cancellable(&mut rw, prompt, true, cancel)
}

#[cfg(feature = "fido2")]
pub fn write_console_message(msg: &str) {
    if let Ok(mut console) = OpenOptions::new().write(true).open("/dev/console") {
        let _ = console.write_all(msg.as_bytes());
        let _ = console.flush();
        return;
    }
    let mut stdout = io::stdout();
    let _ = stdout.write_all(msg.as_bytes());
    let _ = stdout.flush();
}

#[cfg(any(feature = "tpm2", feature = "fido2"))]
fn sysfs_dir_has_entries(path: &Path) -> bool {
    stdfs::read_dir(path)
        .ok()
        .is_some_and(|mut it| it.next().is_some())
}

#[cfg(feature = "tpm2")]
fn load_tpm2_modules(loader: &mut ModuleLoader<KernelBackend>, logger: &Logger) {
    for mod_name in ["tpm", "tpm_tis_core", "tpm_tis", "tpm_crb"] {
        if let Err(e) = loader.load_module(mod_name, Some(logger)) {
            logger.debug(&format!(
                "module '{mod_name}' not loaded (may be built-in or absent): {e}"
            ));
        }
    }
}

#[cfg(feature = "fido2")]
fn load_fido2_modules(loader: &mut ModuleLoader<KernelBackend>, logger: &Logger) {
    for mod_name in ["hid", "usbhid", "hid_generic", "uhid"] {
        if let Err(e) = loader.load_module(mod_name, Some(logger)) {
            logger.debug(&format!(
                "module '{mod_name}' not loaded (may be built-in or absent): {e}"
            ));
        }
    }
    if !sysfs_dir_has_entries(Path::new("/sys/bus/usb/devices")) {
        for mod_name in [
            "xhci_pci", "xhci_hcd", "ehci_pci", "ehci_hcd", "ohci_pci", "uhci_hcd",
        ] {
            if let Err(e) = loader.load_module(mod_name, Some(logger)) {
                logger.debug(&format!(
                    "module '{mod_name}' not loaded (may be built-in or absent): {e}"
                ));
            }
        }
    }
}

#[cfg(feature = "tpm2")]
fn find_tpm2_device(timeout: Duration) -> Option<PathBuf> {
    let deadline = Instant::now() + timeout;
    let mut backoff_ms = 2u64;
    loop {
        for dev in ["/dev/tpmrm0", "/dev/tpm0"] {
            let p = Path::new(dev);
            if p.exists() {
                return Some(p.to_path_buf());
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(backoff_ms).min(deadline - now));
        backoff_ms = (backoff_ms * 2).min(50);
    }
}

#[cfg(any(feature = "tpm2", feature = "fido2"))]
fn try_unlock_with_secret(
    header_file: &mut stdfs::File,
    header: &luks2::LuksHeader,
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

    match luks2::unlock_luks_with_keyslots(header_file, header, b64_pass.as_bytes(), keyslots) {
        Ok(Some(vol)) => {
            logger.info(&format!(
                "unlocked LUKS{} volume {mapping_name} via {token_desc}",
                header.version()
            ));
            return Some(vol);
        }
        Ok(None) => {
            if let Ok(Some(vol)) =
                luks2::unlock_luks_with_keyslots(header_file, header, secret, keyslots)
            {
                logger.info(&format!(
                    "unlocked LUKS{} volume {mapping_name} via {token_desc}",
                    header.version()
                ));
                return Some(vol);
            }
            logger.warn(&format!(
                "{token_desc} secret did not match LUKS{} keyslots for {mapping_name}",
                header.version()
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

#[cfg(feature = "luks2")]
#[allow(clippy::too_many_arguments)]
pub fn coordinate_luks_unlock(
    data_dev_path: &Path,
    header_path: &Path,
    header: &luks2::LuksHeader,
    mapping: &LuksMapping,
    vol_idx: usize,
    preloaded_keyfiles: &[Zeroizing<Vec<u8>>],
    enable_tpm2: bool,
    enable_fido2: bool,
    enable_clevis: bool,
    network_available: bool,
    #[cfg(feature = "ssh")] ssh_server: Option<&SshUnlockServer>,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
    wipe_handles: &mut Vec<thread::JoinHandle<()>>,
) -> io::Result<Option<luks2::UnlockedVolume>> {
    #[cfg(not(feature = "ssh"))]
    let _ = vol_idx;
    #[cfg(not(feature = "tpm2"))]
    let _ = enable_tpm2;
    #[cfg(not(feature = "fido2"))]
    let _ = enable_fido2;
    #[cfg(not(feature = "clevis"))]
    let _ = (enable_clevis, network_available);
    #[cfg(not(any(feature = "tpm2", feature = "fido2")))]
    let _ = loader;

    // Phase 0: Silent keyfile unlocking.
    if !preloaded_keyfiles.is_empty() {
        let mut hdr_file = stdfs::File::open(header_path)?;
        for (idx, kf) in preloaded_keyfiles.iter().enumerate() {
            match luks2::unlock_luks(&mut hdr_file, header, kf.as_slice()) {
                Ok(Some(vol)) => {
                    logger.info(&format!(
                        "unlocked LUKS{} volume {} via keyfile #{}",
                        header.version(),
                        mapping.name,
                        idx + 1
                    ));
                    return Ok(Some(vol));
                }
                Ok(None) => {
                    logger.warn(&format!(
                        "keyfile #{} did not match LUKS{} keyslots for {}",
                        idx + 1,
                        header.version(),
                        mapping.name
                    ));
                }
                Err(e) => {
                    logger.warn(&format!(
                        "keyfile #{} unlock error for {}: {e}",
                        idx + 1,
                        mapping.name
                    ));
                }
            }
        }
    }

    // Phase 1: Silent non-interactive TPM2 auto-unlock (LUKS2 only).
    #[cfg(feature = "tpm2")]
    let (tpm_dev, tpm2_pin_tokens) = if enable_tpm2 {
        let tokens = match header {
            luks2::LuksHeader::V2(h2) => h2.tpm2_tokens(),
            luks2::LuksHeader::V1(_) => Vec::new(),
        };
        if tokens.is_empty() {
            (None, Vec::new())
        } else {
            load_tpm2_modules(loader, logger);
            let tpm_wait = if sysfs_dir_has_entries(Path::new("/sys/class/tpm")) {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(300)
            };
            let dev = find_tpm2_device(tpm_wait);
            if let Some(ref tpm_path) = dev {
                let mut hdr_file = stdfs::File::open(header_path)?;
                let mut pin_tokens = Vec::new();
                for token in tokens {
                    if token.pin {
                        pin_tokens.push(token);
                        continue;
                    }
                    match tpm2::unseal_token(tpm_path, &token, None) {
                        Ok(secret) => {
                            let desc = format!("TPM2 token {}", token.id);
                            if let Some(vol) = try_unlock_with_secret(
                                &mut hdr_file,
                                header,
                                &mapping.name,
                                &desc,
                                &token.keyslots,
                                secret.as_slice(),
                                logger,
                            ) {
                                return Ok(Some(vol));
                            }
                        }
                        Err(e) => {
                            logger.warn(&format!(
                                "TPM2 unseal for {} (token {}) failed: {e}",
                                mapping.name, token.id
                            ));
                        }
                    }
                }
                (dev, pin_tokens)
            } else {
                logger.warn(&format!(
                    "TPM2 token present for {} but no /dev/tpmrm0 or /dev/tpm0 device found",
                    mapping.name
                ));
                (None, Vec::new())
            }
        }
    } else {
        (None, Vec::new())
    };

    // Phase 1b: Silent Clevis Tang (NBDE) auto-unlock (LUKS1 LUKSMeta + LUKS2 tokens).
    #[cfg(feature = "clevis")]
    if enable_clevis {
        let mut hdr_file = stdfs::File::open(header_path)?;
        let clevis_tokens = header.clevis_tokens(&mut hdr_file);
        if !clevis_tokens.is_empty() {
            if !network_available {
                logger.warn(&format!(
                    "Clevis token present for {} but early network is not configured",
                    mapping.name
                ));
            } else {
                for token in clevis_tokens {
                    match clevis::recover_clevis_passphrase(&token) {
                        Ok(secret) => {
                            let keyslots = if token.keyslots.is_empty() {
                                None
                            } else {
                                Some(token.keyslots.as_slice())
                            };
                            let _ = hdr_file.seek(SeekFrom::Start(0));
                            match luks2::unlock_luks_with_keyslots(
                                &mut hdr_file,
                                header,
                                secret.as_slice(),
                                keyslots,
                            ) {
                                Ok(Some(vol)) => {
                                    logger.info(&format!(
                                        "unlocked LUKS{} volume {} via Clevis token {}",
                                        header.version(),
                                        mapping.name,
                                        token.id
                                    ));
                                    return Ok(Some(vol));
                                }
                                Ok(None) => {
                                    logger.warn(&format!(
                                        "Clevis token {} secret did not match keyslots for {}",
                                        token.id, mapping.name
                                    ));
                                }
                                Err(e) => {
                                    logger.warn(&format!(
                                        "Clevis token {} unlock error for {}: {e}",
                                        token.id, mapping.name
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            logger.warn(&format!(
                                "Clevis recovery for {} (token {}) failed: {e}",
                                mapping.name, token.id
                            ));
                        }
                    }
                }
            }
        }
    }

    // Phase 2: FIDO2 credential pre-check and candidate partitioning (LUKS2 only).
    #[cfg(feature = "fido2")]
    let (fido2_touch_only, fido2_pin_required) = if enable_fido2 {
        let tokens = match header {
            luks2::LuksHeader::V2(h2) => h2.fido2_tokens(),
            luks2::LuksHeader::V1(_) => Vec::new(),
        };
        if tokens.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            load_fido2_modules(loader, logger);
            let fido_wait = if sysfs_dir_has_entries(Path::new("/sys/class/hidraw")) {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(400)
            };
            let devices = fido2::find_fido2_devices(fido_wait);
            if devices.is_empty() {
                logger.warn(&format!(
                    "FIDO2 token present for {} but no FIDO2 hidraw device found",
                    mapping.name
                ));
                (Vec::new(), Vec::new())
            } else {
                let mut matched = Vec::new();
                let mut fallback = Vec::new();
                for fido_dev in &devices {
                    for token in &tokens {
                        match fido2::precheck_credential(fido_dev, token) {
                            Ok(PrecheckResult::Matched) => {
                                logger.debug(&format!(
                                    "FIDO2 precheck matched {} on {} (token {})",
                                    mapping.name,
                                    fido_dev.display(),
                                    token.id
                                ));
                                matched.push((fido_dev.clone(), token.clone()));
                            }
                            Ok(PrecheckResult::NoMatch) => {
                                logger.debug(&format!(
                                    "FIDO2 precheck skipped {} on {} (token {}): credential not on key",
                                    mapping.name,
                                    fido_dev.display(),
                                    token.id
                                ));
                            }
                            Ok(PrecheckResult::Unsupported) => {
                                logger.debug(&format!(
                                    "FIDO2 precheck unsupported on {} (token {}); keeping candidate",
                                    fido_dev.display(),
                                    token.id
                                ));
                                fallback.push((fido_dev.clone(), token.clone()));
                            }
                            Err(e) => {
                                logger.debug(&format!(
                                    "FIDO2 precheck error on {} (token {}): {e}",
                                    fido_dev.display(),
                                    token.id
                                ));
                            }
                        }
                    }
                }
                let mut touch_only = Vec::new();
                let mut pin_required = Vec::new();
                for candidate in matched.into_iter().chain(fallback) {
                    if candidate.1.client_pin_required {
                        pin_required.push(candidate);
                    } else {
                        touch_only.push(candidate);
                    }
                }
                (touch_only, pin_required)
            }
        }
    } else {
        (Vec::new(), Vec::new())
    };

    // Phase 3: Concurrent background workers + coordinated foreground console.
    let cancel = CancelToken::new();
    let (tx, rx) = mpsc::channel::<luks2::UnlockedVolume>();
    let prompt_str = format!(
        "Enter passphrase for {} ({}): ",
        mapping.name,
        data_dev_path.display()
    );

    #[cfg(feature = "ssh")]
    let ssh_active = ssh_server.is_some();
    #[cfg(not(feature = "ssh"))]
    let ssh_active = false;

    #[cfg(feature = "fido2")]
    let touch_fido2_active = !fido2_touch_only.is_empty();
    #[cfg(not(feature = "fido2"))]
    let touch_fido2_active = false;

    let shared_scratch = Arc::new(Mutex::new(luks2::Argon2Scratch::new()));
    let prealloc_blocks = header.max_argon2_block_count();

    #[cfg_attr(not(any(feature = "ssh", feature = "fido2")), allow(unused_variables))]
    thread::scope(|s| {
        #[cfg(feature = "ssh")]
        if let Some(srv) = ssh_server {
            let cancel_ssh = cancel.clone();
            let tx_ssh = tx.clone();
            let prompt_ssh = prompt_str.clone();
            let scratch_ssh = Arc::clone(&shared_scratch);
            s.spawn(move || {
                srv.set_active_volume(vol_idx, prompt_ssh);
                let mut hdr_file = match stdfs::File::open(header_path) {
                    Ok(f) => f,
                    Err(e) => {
                        logger.warn(&format!(
                            "SSH worker failed to open {}: {e}",
                            header_path.display()
                        ));
                        srv.clear_active_volume();
                        return;
                    }
                };
                let mut attempts = 0usize;
                let max_attempts = 5usize;
                while !cancel_ssh.is_cancelled() && attempts < max_attempts {
                    let Some(attempt) = srv.recv_attempt_timeout(Duration::from_millis(50)) else {
                        continue;
                    };
                    if cancel_ssh.is_cancelled() || attempt.volume_index != vol_idx {
                        let _ = attempt.responder.send(UnlockOutcome::Done);
                        continue;
                    }
                    attempts += 1;
                    let t_kdf = logger.timer_start();
                    let unlock_res = {
                        let mut scratch = scratch_ssh.lock().unwrap();
                        luks2::unlock_luks_with_scratch(
                            &mut hdr_file,
                            header,
                            attempt.passphrase.as_bytes(),
                            &mut scratch,
                            Some(logger),
                        )
                    };
                    logger.log_timing(&format!("luks.{}.ssh_unlock_kdf", mapping.name), t_kdf);
                    match unlock_res {
                        Ok(Some(vol)) => {
                            let _ = attempt.responder.send(UnlockOutcome::Unlocked);
                            cancel_ssh.cancel();
                            logger.log_timing_mark(&format!(
                                "luks.{}.ssh_unlock_signaled",
                                mapping.name
                            ));
                            let _ = tx_ssh.send(vol);
                            break;
                        }
                        Ok(None) => {
                            let _ = attempt.responder.send(UnlockOutcome::Incorrect);
                            logger.warn(&format!(
                                "incorrect SSH passphrase for {} (attempt {attempts}/{max_attempts})",
                                mapping.name
                            ));
                        }
                        Err(e) => {
                            let _ = attempt.responder.send(UnlockOutcome::Incorrect);
                            logger.warn(&format!(
                                "SSH unlock error for {}: {e}",
                                mapping.name
                            ));
                        }
                    }
                }
                srv.clear_active_volume();
            });
        }

        if prealloc_blocks > 0 {
            let scratch_pre = Arc::clone(&shared_scratch);
            let cancel_pre = cancel.clone();
            s.spawn(move || {
                let mut guard = scratch_pre.lock().unwrap();
                let t_pre = logger.timer_start();
                let completed =
                    guard.ensure_blocks_cancellable(prealloc_blocks, || cancel_pre.is_cancelled());
                if completed {
                    logger.log_timing("luks2.argon2_prealloc", t_pre);
                }
            });
        }

        #[cfg(feature = "fido2")]
        if !fido2_touch_only.is_empty() {
            let cancel_fido = cancel.clone();
            let tx_fido = tx.clone();
            let touch_candidates = &fido2_touch_only;
            s.spawn(move || {
                for (fido_dev, token) in touch_candidates {
                    if cancel_fido.is_cancelled() {
                        break;
                    }
                    let mut touch_prompted = false;
                    let mut touch_cb = || {
                        if !touch_prompted && !cancel_fido.is_cancelled() {
                            touch_prompted = true;
                            write_console_message(&format!(
                                "\nTouch FIDO2 security key for {}...\n",
                                mapping.name
                            ));
                        }
                    };
                    let mut no_pin = || {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "unexpected PIN request on touch-only FIDO2 token",
                        ))
                    };
                    match fido2::unlock_token_cancellable(
                        fido_dev,
                        token,
                        cancel_fido.as_arc(),
                        &mut no_pin,
                        &mut touch_cb,
                    ) {
                        Ok(Fido2UnlockResult::Unlocked(secret)) => {
                            if let Ok(mut hdr_file) = stdfs::File::open(header_path) {
                                let desc = format!("FIDO2 token {}", token.id);
                                if let Some(vol) = try_unlock_with_secret(
                                    &mut hdr_file,
                                    header,
                                    &mapping.name,
                                    &desc,
                                    &token.keyslots,
                                    secret.as_slice(),
                                    logger,
                                ) {
                                    cancel_fido.cancel();
                                    let _ = tx_fido.send(vol);
                                    break;
                                }
                            }
                        }
                        Ok(Fido2UnlockResult::WrongKey) => continue,
                        Ok(Fido2UnlockResult::Cancelled) => break,
                        Err(e) => {
                            logger.warn(&format!(
                                "FIDO2 unlock for {} on {} (token {}) failed: {e}",
                                mapping.name,
                                fido_dev.display(),
                                token.id
                            ));
                        }
                    }
                }
            });
        }

        // Foreground coordinated console prompts.
        #[cfg_attr(not(any(feature = "tpm2", feature = "fido2")), allow(unused_mut))]
        let mut fg_done = false;

        // 3a. TPM2 PIN tokens.
        #[cfg(feature = "tpm2")]
        if !fg_done && let Some(ref tpm_path) = tpm_dev {
            for token in &tpm2_pin_tokens {
                if cancel.is_cancelled() || fg_done {
                    break;
                }
                let tpm_prompt =
                    format!("Enter TPM2 PIN for {} (empty/Esc to skip): ", mapping.name);
                for _attempt in 1..=3 {
                    match read_console_line_cancellable(&tpm_prompt, &cancel) {
                        Ok(PromptInput::Cancelled) => {
                            fg_done = true;
                            break;
                        }
                        Ok(PromptInput::Aborted | PromptInput::Eof) => break,
                        Ok(PromptInput::Line(pin)) => {
                            if pin.is_empty() {
                                break;
                            }
                            match tpm2::unseal_token(tpm_path, token, Some(pin.as_bytes())) {
                                Ok(secret) => {
                                    if let Ok(mut hdr_file) = stdfs::File::open(header_path) {
                                        let desc = format!("TPM2 token {}", token.id);
                                        if let Some(vol) = try_unlock_with_secret(
                                            &mut hdr_file,
                                            header,
                                            &mapping.name,
                                            &desc,
                                            &token.keyslots,
                                            secret.as_slice(),
                                            logger,
                                        ) {
                                            cancel.cancel();
                                            let _ = tx.send(vol);
                                            fg_done = true;
                                            break;
                                        }
                                    }
                                }
                                Err(e) => {
                                    logger.warn(&format!(
                                        "TPM2 unseal for {} (token {}) failed: {e}",
                                        mapping.name, token.id
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            logger.warn(&format!("failed to read TPM2 PIN: {e}"));
                            break;
                        }
                    }
                }
            }
        }

        // 3b. FIDO2 PIN tokens.
        #[cfg(feature = "fido2")]
        if !fg_done && !fido2_pin_required.is_empty() {
            for (fido_dev, token) in &fido2_pin_required {
                if cancel.is_cancelled() || fg_done {
                    break;
                }
                let pin_prompt =
                    format!("Enter FIDO2 PIN for {} (empty/Esc to skip): ", mapping.name);
                for _attempt in 1..=3 {
                    match read_console_line_cancellable(&pin_prompt, &cancel) {
                        Ok(PromptInput::Cancelled) => {
                            fg_done = true;
                            break;
                        }
                        Ok(PromptInput::Aborted | PromptInput::Eof) => break,
                        Ok(PromptInput::Line(pin)) => {
                            if pin.is_empty() {
                                break;
                            }
                            let mut touch_prompted = false;
                            let mut touch_cb = || {
                                if !touch_prompted && !cancel.is_cancelled() {
                                    touch_prompted = true;
                                    write_console_message(&format!(
                                        "Touch FIDO2 security key for {}...\n",
                                        mapping.name
                                    ));
                                }
                            };
                            let mut pin_once = Some(pin);
                            let mut pin_cb = || {
                                pin_once.take().ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        "FIDO2 PIN requested more than once",
                                    )
                                })
                            };
                            match fido2::unlock_token_cancellable(
                                fido_dev,
                                token,
                                cancel.as_arc(),
                                &mut pin_cb,
                                &mut touch_cb,
                            ) {
                                Ok(Fido2UnlockResult::Unlocked(secret)) => {
                                    if let Ok(mut hdr_file) = stdfs::File::open(header_path) {
                                        let desc = format!("FIDO2 token {}", token.id);
                                        if let Some(vol) = try_unlock_with_secret(
                                            &mut hdr_file,
                                            header,
                                            &mapping.name,
                                            &desc,
                                            &token.keyslots,
                                            secret.as_slice(),
                                            logger,
                                        ) {
                                            cancel.cancel();
                                            let _ = tx.send(vol);
                                            fg_done = true;
                                            break;
                                        }
                                    }
                                }
                                Ok(Fido2UnlockResult::WrongKey) => break,
                                Ok(Fido2UnlockResult::Cancelled) => {
                                    fg_done = true;
                                    break;
                                }
                                Err(e) => {
                                    logger.warn(&format!(
                                        "FIDO2 unlock for {} on {} (token {}) failed: {e}",
                                        mapping.name,
                                        fido_dev.display(),
                                        token.id
                                    ));
                                }
                            }
                        }
                        Err(e) => {
                            logger.warn(&format!("failed to read FIDO2 PIN: {e}"));
                            break;
                        }
                    }
                }
            }
        }

        // 3c. Local console passphrase (coexists with SSH and touch-only FIDO2).
        if !fg_done && !cancel.is_cancelled() {
            let local_prompt = if touch_fido2_active {
                format!(
                    "Enter passphrase for {} ({}) or touch FIDO2 key: ",
                    mapping.name,
                    data_dev_path.display()
                )
            } else {
                prompt_str.clone()
            };

            let mut attempts = 0usize;
            let max_attempts = 5usize;
            while attempts < max_attempts && !cancel.is_cancelled() {
                match read_console_line_cancellable(&local_prompt, &cancel) {
                    Ok(PromptInput::Cancelled) => break,
                    Ok(PromptInput::Aborted) => {
                        if ssh_active || touch_fido2_active {
                            continue;
                        }
                        break;
                    }
                    Ok(PromptInput::Eof) => {
                        if ssh_active || touch_fido2_active {
                            cancel.wait_cancelled();
                        }
                        break;
                    }
                    Ok(PromptInput::Line(pass)) => {
                        attempts += 1;
                        let mut hdr_file = match stdfs::File::open(header_path) {
                            Ok(f) => f,
                            Err(e) => {
                                logger.warn(&format!(
                                    "failed to open {}: {e}",
                                    header_path.display()
                                ));
                                break;
                            }
                        };
                        let unlock_res = {
                            let mut scratch = shared_scratch.lock().unwrap();
                            luks2::unlock_luks_with_scratch(
                                &mut hdr_file,
                                header,
                                pass.as_bytes(),
                                &mut scratch,
                                Some(logger),
                            )
                        };
                        match unlock_res {
                            Ok(Some(vol)) => {
                                cancel.cancel();
                                let _ = tx.send(vol);
                                break;
                            }
                            Ok(None) => {
                                logger.warn(&format!(
                                    "incorrect passphrase for {} (attempt {attempts}/{max_attempts})",
                                    mapping.name
                                ));
                            }
                            Err(e) => {
                                logger.warn(&format!(
                                    "passphrase unlock error for {}: {e}",
                                    mapping.name
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        logger.warn(&format!("console read error: {e}"));
                        if ssh_active || touch_fido2_active {
                            cancel.wait_cancelled();
                        }
                        break;
                    }
                }
            }
        }

        cancel.cancel();
    });

    logger.log_timing_mark(&format!("luks.{}.prompt_scope_exit", mapping.name));
    let scratch = {
        let mut guard = shared_scratch.lock().unwrap();
        std::mem::replace(&mut *guard, luks2::Argon2Scratch::new())
    };
    if let Some(handle) = scratch.drop_async() {
        wipe_handles.push(handle);
    }
    Ok(rx.try_recv().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PipeStream {
        reader: stdfs::File,
        writer: stdfs::File,
        _sink: stdfs::File,
    }

    impl PipeStream {
        fn new() -> (Self, stdfs::File) {
            let mut fds = [0i32; 2];
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            let mut out_fds = [0i32; 2];
            assert_eq!(unsafe { libc::pipe(out_fds.as_mut_ptr()) }, 0);
            let reader = unsafe { stdfs::File::from_raw_fd(fds[0]) };
            let feeder = unsafe { stdfs::File::from_raw_fd(fds[1]) };
            let _sink = unsafe { stdfs::File::from_raw_fd(out_fds[0]) };
            let writer = unsafe { stdfs::File::from_raw_fd(out_fds[1]) };
            (
                Self {
                    reader,
                    writer,
                    _sink,
                },
                feeder,
            )
        }
    }

    impl Read for PipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.reader.read(buf)
        }
    }

    impl Write for PipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writer.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.writer.flush()
        }
    }

    impl AsRawFd for PipeStream {
        fn as_raw_fd(&self) -> std::os::fd::RawFd {
            self.reader.as_raw_fd()
        }
    }

    #[test]
    fn read_line_cancellable_reads_line_and_handles_backspace() {
        let (mut stream, mut feeder) = PipeStream::new();
        let cancel = CancelToken::new();
        feeder.write_all(b"abc\x7fdef\n").unwrap();
        feeder.flush().unwrap();

        match read_line_cancellable(&mut stream, "Prompt: ", false, &cancel).unwrap() {
            PromptInput::Line(line) => assert_eq!(line.as_str(), "abdef"),
            other => panic!("expected Line, got {other:?}"),
        }
    }

    #[test]
    fn read_line_cancellable_cancels_prompt_immediately_from_another_thread() {
        let (mut stream, _feeder) = PipeStream::new();
        let cancel = CancelToken::new();
        let cancel_bg = cancel.clone();

        let started = std::time::Instant::now();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(5));
            cancel_bg.cancel();
        });

        let res = read_line_cancellable(&mut stream, "Prompt: ", false, &cancel).unwrap();
        let elapsed = started.elapsed();
        handle.join().unwrap();
        assert!(matches!(res, PromptInput::Cancelled));
        assert!(
            elapsed < Duration::from_millis(45),
            "expected prompt cancel to wake immediately, took {elapsed:?}"
        );
    }

    #[test]
    fn read_line_cancellable_returns_aborted_on_escape_and_ctrl_c() {
        let (mut stream1, mut feeder1) = PipeStream::new();
        let cancel = CancelToken::new();
        feeder1.write_all(b"secret\x1b").unwrap();
        feeder1.flush().unwrap();
        let res1 = read_line_cancellable(&mut stream1, "", false, &cancel).unwrap();
        assert!(matches!(res1, PromptInput::Aborted));

        let (mut stream2, mut feeder2) = PipeStream::new();
        feeder2.write_all(b"\x03").unwrap();
        feeder2.flush().unwrap();
        let res2 = read_line_cancellable(&mut stream2, "", false, &cancel).unwrap();
        assert!(matches!(res2, PromptInput::Aborted));
    }
}
