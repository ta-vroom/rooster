use crate::log::Logger;
use crate::modules::{KernelBackend, ModuleLoader};
#[cfg(feature = "ssh")]
use crate::prompt::{self, CancelToken, PromptInput};
#[cfg(feature = "ssh")]
use crate::ssh::{SshUnlockServer, UnlockOutcome};
use crate::syscall;
use rooster_common::cmdline::{BootParams, RootSpec};
use rooster_common::config::InitConfig;
use std::io;
#[cfg(feature = "ssh")]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(feature = "ssh")]
use std::sync::Mutex;
#[cfg(feature = "ssh")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
#[cfg(feature = "ssh")]
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZfsRootTarget {
    Auto,
    Pool { pool: String },
    Dataset { pool: String, dataset: String },
}

fn parse_zfs_target_str(spec: &str) -> Option<ZfsRootTarget> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("AUTO") {
        return Some(ZfsRootTarget::Auto);
    }
    if let Some((pool, _)) = trimmed.split_once('/') {
        if pool.is_empty() {
            return None;
        }
        Some(ZfsRootTarget::Dataset {
            pool: pool.to_string(),
            dataset: trimmed.to_string(),
        })
    } else {
        Some(ZfsRootTarget::Pool {
            pool: trimmed.to_string(),
        })
    }
}

pub fn resolve_zfs_root_target(params: &BootParams, config: &InitConfig) -> Option<ZfsRootTarget> {
    if !params.zfs_enabled {
        return None;
    }
    match &params.root {
        Some(RootSpec::Zfs(spec)) => parse_zfs_target_str(spec),
        Some(RootSpec::Path(p)) if params.rootfstype.as_deref() == Some("zfs") => {
            parse_zfs_target_str(p)
        }
        None if config.zfs.enable => config.zfs.pool.as_deref().and_then(parse_zfs_target_str),
        _ => None,
    }
}

pub fn build_zpool_import_args(
    target: &ZfsRootTarget,
    cachefile: Option<&Path>,
    force: bool,
) -> Vec<String> {
    let mut args = vec![
        "import".to_string(),
        "-N".to_string(),
        "-R".to_string(),
        "/newroot".to_string(),
    ];
    if force {
        args.push("-f".to_string());
    }
    if let Some(cf) = cachefile {
        args.push("-c".to_string());
        args.push(cf.to_string_lossy().into_owned());
    } else {
        args.push("-d".to_string());
        args.push("/dev".to_string());
    }
    match target {
        ZfsRootTarget::Auto => args.push("-a".to_string()),
        ZfsRootTarget::Pool { pool } | ZfsRootTarget::Dataset { pool, .. } => {
            args.push(pool.clone());
        }
    }
    args
}

pub fn format_zfs_mount_options(rw: bool, rootflags: &[String]) -> (libc::c_ulong, String) {
    let mut flags: libc::c_ulong = if !rw {
        libc::MS_RDONLY as libc::c_ulong
    } else {
        0
    };

    let mut data_opts = Vec::new();
    for flag in rootflags {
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
            other => {
                if !data_opts.iter().any(|existing| existing == other) {
                    data_opts.push(other.to_string());
                }
            }
        }
    }

    if !data_opts.iter().any(|existing| existing == "zfsutil") {
        data_opts.push("zfsutil".to_string());
    }

    (flags, data_opts.join(","))
}

fn find_zfs_tool(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let p = Path::new(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn wait_for_dev_zfs(timeout: Duration) -> io::Result<()> {
    let dev_zfs = Path::new("/dev/zfs");
    let deadline = Instant::now() + timeout;
    let mut backoff_ms = 2u64;
    while !dev_zfs.exists() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "/dev/zfs not found (is the zfs kernel module loaded or built in?)",
            ));
        }
        thread::sleep(Duration::from_millis(backoff_ms).min(deadline - now));
        backoff_ms = (backoff_ms * 2).min(50);
    }
    Ok(())
}

pub fn resolve_bootfs_from_zpool_list(
    zpool_bin: &Path,
    target: &ZfsRootTarget,
) -> io::Result<String> {
    match target {
        ZfsRootTarget::Dataset { dataset, .. } => Ok(dataset.clone()),
        ZfsRootTarget::Pool { pool } => {
            let output = Command::new(zpool_bin)
                .args(["list", "-H", "-o", "name,bootfs", pool])
                .output()?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(io::Error::other(format!(
                    "zpool list failed for pool '{pool}': {}",
                    stderr.trim()
                )));
            }
            parse_bootfs_output(&String::from_utf8_lossy(&output.stdout), Some(pool))
        }
        ZfsRootTarget::Auto => {
            let output = Command::new(zpool_bin)
                .args(["list", "-H", "-o", "name,bootfs"])
                .output()?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(io::Error::other(format!(
                    "zpool list failed: {}",
                    stderr.trim()
                )));
            }
            parse_bootfs_output(&String::from_utf8_lossy(&output.stdout), None)
        }
    }
}

fn parse_bootfs_output(stdout: &str, expected_pool: Option<&str>) -> io::Result<String> {
    for line in stdout.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(bootfs) = fields.next() else {
            continue;
        };
        if let Some(exp) = expected_pool
            && name != exp
        {
            continue;
        }
        if !bootfs.is_empty() && bootfs != "-" {
            return Ok(bootfs.to_string());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no ZFS pool has a 'bootfs' property set (pass root=ZFS=<pool>/<dataset>)",
    ))
}

fn run_zpool_import(zpool_bin: &Path, args: &[String]) -> io::Result<()> {
    let output = Command::new(zpool_bin).args(args).output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(io::Error::other(format!(
        "zpool {} failed: {}",
        args.join(" "),
        stderr.trim()
    )))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ZfsEncryptionInfo {
    encryption: String,
    keystatus: String,
    keylocation: String,
    keyformat: String,
    encryption_root: String,
}

impl ZfsEncryptionInfo {
    fn needs_key_load(&self) -> bool {
        self.encryption != "off" && self.encryption != "-" && self.keystatus == "unavailable"
    }

    fn uses_prompt(&self) -> bool {
        self.keylocation == "prompt"
    }

    fn supports_prompt_fallback(&self) -> bool {
        self.keyformat == "passphrase" || self.keyformat == "hex"
    }
}

fn query_zfs_encryption_info(
    zfs_bin: &Path,
    dataset: &str,
) -> io::Result<Option<ZfsEncryptionInfo>> {
    let output = Command::new(zfs_bin)
        .args([
            "get",
            "-H",
            "-o",
            "value",
            "encryption,keystatus,keylocation,keyformat,encryptionroot",
            dataset,
        ])
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines().map(str::trim);
    let encryption = lines.next().unwrap_or("off").to_string();
    let keystatus = lines.next().unwrap_or("-").to_string();
    let keylocation = lines.next().unwrap_or("none").to_string();
    let keyformat = lines.next().unwrap_or("none").to_string();
    let raw_enc_root = lines.next().unwrap_or("-");
    let encryption_root = if raw_enc_root.is_empty() || raw_enc_root == "-" {
        dataset.to_string()
    } else {
        raw_enc_root.to_string()
    };

    Ok(Some(ZfsEncryptionInfo {
        encryption,
        keystatus,
        keylocation,
        keyformat,
        encryption_root,
    }))
}

#[cfg(feature = "ssh")]
fn run_zfs_load_key_with_passphrase(
    zfs_bin: &Path,
    dataset: &str,
    passphrase: &str,
) -> io::Result<Result<(), String>> {
    let mut child = Command::new(zfs_bin)
        .args(["load-key", "-L", "prompt", dataset])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        let mut payload = Zeroizing::new(Vec::with_capacity(passphrase.len() + 1));
        payload.extend_from_slice(passphrase.as_bytes());
        payload.push(b'\n');
        if let Err(e) = stdin.write_all(&payload)
            && e.kind() != io::ErrorKind::BrokenPipe
        {
            let _ = child.wait();
            return Err(e);
        }
        if let Err(e) = stdin.flush()
            && e.kind() != io::ErrorKind::BrokenPipe
        {
            let _ = child.wait();
            return Err(e);
        }
    }

    let output = child.wait_with_output()?;
    if output.status.success() {
        Ok(Ok(()))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("zfs load-key exited with {}", output.status)
        } else {
            stderr
        };
        Ok(Err(detail))
    }
}

#[cfg(feature = "ssh")]
fn coordinate_zfs_key_unlock_with_console<F>(
    zfs_bin: &Path,
    dataset: &str,
    vol_idx: usize,
    ssh_server: &SshUnlockServer,
    logger: &Logger,
    read_console: F,
) -> io::Result<()>
where
    F: Fn(&str, &CancelToken) -> io::Result<PromptInput> + Send,
{
    const MAX_ATTEMPTS: usize = 5;

    let cancel = CancelToken::new();
    let unlocked = Mutex::new(false);
    let ssh_done = AtomicBool::new(false);
    let prompt_str = format!("Enter passphrase for ZFS dataset {dataset}: ");

    thread::scope(|s| {
        let cancel_ssh = cancel.clone();
        let unlocked_ref = &unlocked;
        let ssh_done_ref = &ssh_done;
        let prompt_ssh = prompt_str.clone();

        s.spawn(move || {
            ssh_server.set_active_volume(vol_idx, prompt_ssh);
            let mut attempts = 0usize;
            while !cancel_ssh.is_cancelled() && attempts < MAX_ATTEMPTS {
                let Some(attempt) = ssh_server.recv_attempt_timeout(Duration::from_millis(50))
                else {
                    continue;
                };
                if cancel_ssh.is_cancelled() || attempt.volume_index != vol_idx {
                    let _ = attempt.responder.send(UnlockOutcome::Done);
                    continue;
                }
                attempts += 1;

                let mut guard = unlocked_ref.lock().unwrap();
                if *guard {
                    drop(guard);
                    let _ = attempt.responder.send(UnlockOutcome::Done);
                    break;
                }

                match run_zfs_load_key_with_passphrase(zfs_bin, dataset, &attempt.passphrase) {
                    Ok(Ok(())) => {
                        *guard = true;
                        drop(guard);
                        let _ = attempt.responder.send(UnlockOutcome::Unlocked);
                        cancel_ssh.cancel();
                        logger.info(&format!("unlocked ZFS dataset {dataset} via SSH"));
                        break;
                    }
                    Ok(Err(msg)) => {
                        drop(guard);
                        let _ = attempt.responder.send(UnlockOutcome::Incorrect);
                        logger.warn(&format!(
                            "incorrect SSH passphrase for ZFS dataset {dataset} (attempt {attempts}/{MAX_ATTEMPTS}): {msg}"
                        ));
                    }
                    Err(e) => {
                        drop(guard);
                        let _ = attempt.responder.send(UnlockOutcome::Incorrect);
                        logger.warn(&format!(
                            "SSH zfs load-key error for {dataset}: {e}"
                        ));
                    }
                }
            }
            ssh_server.clear_active_volume();
            ssh_done_ref.store(true, Ordering::Release);
        });

        let mut attempts = 0usize;
        while !cancel.is_cancelled() && attempts < MAX_ATTEMPTS {
            match read_console(&prompt_str, &cancel) {
                Ok(PromptInput::Cancelled) => break,
                Ok(PromptInput::Aborted) => continue,
                Ok(PromptInput::Eof) => {
                    while !cancel.is_cancelled() && !ssh_done.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(50));
                    }
                    break;
                }
                Ok(PromptInput::Line(pass)) => {
                    attempts += 1;
                    let mut guard = unlocked.lock().unwrap();
                    if *guard {
                        break;
                    }
                    match run_zfs_load_key_with_passphrase(zfs_bin, dataset, &pass) {
                        Ok(Ok(())) => {
                            *guard = true;
                            drop(guard);
                            cancel.cancel();
                            logger.info(&format!("unlocked ZFS dataset {dataset} via console"));
                            break;
                        }
                        Ok(Err(msg)) => {
                            drop(guard);
                            logger.warn(&format!(
                                "incorrect passphrase for ZFS dataset {dataset} (attempt {attempts}/{MAX_ATTEMPTS}): {msg}"
                            ));
                        }
                        Err(e) => {
                            drop(guard);
                            logger.warn(&format!("console zfs load-key error for {dataset}: {e}"));
                        }
                    }
                }
                Err(e) => {
                    logger.warn(&format!("console read error: {e}"));
                    while !cancel.is_cancelled() && !ssh_done.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(50));
                    }
                    break;
                }
            }
        }

        cancel.cancel();
    });

    if *unlocked.lock().unwrap() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("failed to unlock ZFS dataset {dataset}"),
        ))
    }
}

#[cfg(feature = "ssh")]
fn maybe_load_zfs_encryption_key_with_console<F>(
    zfs_bin: &Path,
    dataset: &str,
    ssh_server: Option<&SshUnlockServer>,
    vol_idx: usize,
    logger: &Logger,
    read_console: F,
) -> io::Result<()>
where
    F: Fn(&str, &CancelToken) -> io::Result<PromptInput> + Send,
{
    let Some(info) = query_zfs_encryption_info(zfs_bin, dataset)? else {
        return Ok(());
    };
    if !info.needs_key_load() {
        return Ok(());
    }

    let enc_root = &info.encryption_root;
    if !info.uses_prompt() {
        logger.info(&format!(
            "loading ZFS encryption key for {enc_root} (keylocation={})",
            info.keylocation
        ));
        let output = Command::new(zfs_bin)
            .args(["load-key", enc_root])
            .stdin(Stdio::null())
            .output()?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        logger.warn(&format!(
            "zfs load-key {enc_root} failed ({}): {}",
            output.status,
            stderr.trim()
        ));
        if !info.supports_prompt_fallback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("zfs load-key {enc_root} failed with {}", output.status),
            ));
        }
        logger.info(&format!(
            "falling back to passphrase prompt for ZFS dataset {enc_root}"
        ));
    } else {
        logger.info(&format!("loading ZFS encryption key for {enc_root}"));
    }

    if let Some(srv) = ssh_server {
        return coordinate_zfs_key_unlock_with_console(
            zfs_bin,
            enc_root,
            vol_idx,
            srv,
            logger,
            read_console,
        );
    }

    let mut args = vec!["load-key"];
    if !info.uses_prompt() {
        args.push("-L");
        args.push("prompt");
    }
    args.push(enc_root);
    let status = Command::new(zfs_bin)
        .args(&args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()?;
    if !status.success() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("zfs load-key {enc_root} failed with {status}"),
        ));
    }
    Ok(())
}

fn maybe_load_zfs_encryption_key(
    zfs_bin: &Path,
    dataset: &str,
    #[cfg(feature = "ssh")] ssh_server: Option<&SshUnlockServer>,
    #[cfg(feature = "ssh")] vol_idx: usize,
    logger: &Logger,
) -> io::Result<()> {
    #[cfg(feature = "ssh")]
    {
        maybe_load_zfs_encryption_key_with_console(
            zfs_bin,
            dataset,
            ssh_server,
            vol_idx,
            logger,
            prompt::read_console_line_cancellable,
        )
    }
    #[cfg(not(feature = "ssh"))]
    {
        let Some(info) = query_zfs_encryption_info(zfs_bin, dataset)? else {
            return Ok(());
        };
        if !info.needs_key_load() {
            return Ok(());
        }

        let enc_root = &info.encryption_root;
        if !info.uses_prompt() {
            logger.info(&format!(
                "loading ZFS encryption key for {enc_root} (keylocation={})",
                info.keylocation
            ));
            let output = Command::new(zfs_bin)
                .args(["load-key", enc_root])
                .stdin(Stdio::null())
                .output()?;
            if output.status.success() {
                return Ok(());
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            logger.warn(&format!(
                "zfs load-key {enc_root} failed ({}): {}",
                output.status,
                stderr.trim()
            ));
            if !info.supports_prompt_fallback() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("zfs load-key {enc_root} failed with {}", output.status),
                ));
            }
            logger.info(&format!(
                "falling back to passphrase prompt for ZFS dataset {enc_root}"
            ));
        } else {
            logger.info(&format!("loading ZFS encryption key for {enc_root}"));
        }

        let mut args = vec!["load-key"];
        if !info.uses_prompt() {
            args.push("-L");
            args.push("prompt");
        }
        args.push(enc_root);
        let status = Command::new(zfs_bin)
            .args(&args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()?;
        if !status.success() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("zfs load-key {enc_root} failed with {status}"),
            ));
        }
        Ok(())
    }
}

pub fn mount_zfs_root(
    target: &ZfsRootTarget,
    params: &BootParams,
    config: &InitConfig,
    #[cfg(feature = "ssh")] ssh_server: Option<&SshUnlockServer>,
    #[cfg(feature = "ssh")] vol_idx: usize,
    loader: &mut ModuleLoader<KernelBackend>,
    logger: &Logger,
) -> io::Result<libc::c_ulong> {
    if let Err(e) = loader.load_module("zfs", Some(logger)) {
        logger.debug(&format!("module 'zfs' not loaded (may be built-in): {e}"));
    }
    wait_for_dev_zfs(Duration::from_secs(2))?;

    let zpool_bin = find_zfs_tool("zpool").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "'zpool' binary not found inside initramfs (rebuild with --enable-zfs)",
        )
    })?;

    let force = params.zfs_force || config.zfs.force_import;
    let cachefile_path = config
        .zfs
        .cachefile
        .as_deref()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/zfs/zpool.cache"));

    let mut imported = false;
    if cachefile_path.is_file() {
        let args = build_zpool_import_args(target, Some(&cachefile_path), force);
        logger.debug(&format!(
            "attempting ZFS pool import via cachefile {}",
            cachefile_path.display()
        ));
        if let Err(e) = run_zpool_import(&zpool_bin, &args) {
            logger.warn(&format!(
                "cachefile ZFS import failed ({e}); retrying with -d /dev"
            ));
        } else {
            imported = true;
        }
    }

    if !imported {
        let args = build_zpool_import_args(target, None, force);
        run_zpool_import(&zpool_bin, &args)?;
    }

    let dataset = resolve_bootfs_from_zpool_list(&zpool_bin, target)?;
    if let Some(zfs_bin) = find_zfs_tool("zfs") {
        maybe_load_zfs_encryption_key(
            &zfs_bin,
            &dataset,
            #[cfg(feature = "ssh")]
            ssh_server,
            #[cfg(feature = "ssh")]
            vol_idx,
            logger,
        )?;
    }

    let (flags, mount_data) = format_zfs_mount_options(params.rw, &params.rootflags);
    logger.info(&format!(
        "mounting ZFS dataset {} ({}) onto /newroot",
        dataset,
        if (flags & libc::MS_RDONLY as libc::c_ulong) != 0 {
            "ro"
        } else {
            "rw"
        }
    ));

    syscall::mount(
        Some(&dataset),
        "/newroot",
        Some("zfs"),
        flags,
        Some(&mount_data),
    )?;
    Ok(flags)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rooster_common::cmdline::parse_cmdline;
    use rooster_common::config::ZfsConfig;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn resolves_zfs_root_target_variants() {
        let cfg = InitConfig::default();

        assert_eq!(
            resolve_zfs_root_target(&parse_cmdline("root=ZFS=rpool/ROOT/default"), &cfg),
            Some(ZfsRootTarget::Dataset {
                pool: "rpool".to_string(),
                dataset: "rpool/ROOT/default".to_string(),
            })
        );
        assert_eq!(
            resolve_zfs_root_target(&parse_cmdline("root=zfs:AUTO"), &cfg),
            Some(ZfsRootTarget::Auto)
        );
        assert_eq!(
            resolve_zfs_root_target(&parse_cmdline("root=zfs:rpool"), &cfg),
            Some(ZfsRootTarget::Pool {
                pool: "rpool".to_string(),
            })
        );
        assert_eq!(
            resolve_zfs_root_target(&parse_cmdline("root=rpool/ROOT rootfstype=zfs"), &cfg),
            Some(ZfsRootTarget::Dataset {
                pool: "rpool".to_string(),
                dataset: "rpool/ROOT".to_string(),
            })
        );
        assert_eq!(
            resolve_zfs_root_target(&parse_cmdline("root=ZFS=rpool/ROOT rd.zfs=0"), &cfg),
            None
        );
        assert_eq!(
            resolve_zfs_root_target(&parse_cmdline("root=/dev/vda1"), &cfg),
            None
        );

        let cfg_pool = InitConfig {
            zfs: ZfsConfig {
                enable: true,
                pool: Some("tank".to_string()),
                ..ZfsConfig::default()
            },
            ..InitConfig::default()
        };
        assert_eq!(
            resolve_zfs_root_target(&parse_cmdline(""), &cfg_pool),
            Some(ZfsRootTarget::Pool {
                pool: "tank".to_string(),
            })
        );
    }

    #[test]
    fn builds_zpool_import_args_and_mount_options() {
        let target = ZfsRootTarget::Dataset {
            pool: "rpool".to_string(),
            dataset: "rpool/ROOT/default".to_string(),
        };
        assert_eq!(
            build_zpool_import_args(&target, Some(Path::new("/etc/zfs/zpool.cache")), false),
            vec![
                "import",
                "-N",
                "-R",
                "/newroot",
                "-c",
                "/etc/zfs/zpool.cache",
                "rpool"
            ]
        );
        assert_eq!(
            build_zpool_import_args(&ZfsRootTarget::Auto, None, true),
            vec!["import", "-N", "-R", "/newroot", "-f", "-d", "/dev", "-a"]
        );

        let (flags_ro, data_ro) =
            format_zfs_mount_options(false, &["noatime".to_string(), "zfsutil".to_string()]);
        assert_ne!(flags_ro & (libc::MS_RDONLY as libc::c_ulong), 0);
        assert_ne!(flags_ro & (libc::MS_NOATIME as libc::c_ulong), 0);
        assert_eq!(data_ro, "zfsutil");

        let (flags_rw, data_rw) = format_zfs_mount_options(true, &["X-mount.mkdir".to_string()]);
        assert_eq!(flags_rw, 0);
        assert_eq!(data_rw, "X-mount.mkdir,zfsutil");
    }

    #[test]
    fn resolves_bootfs_from_mock_zpool_script() {
        let dir = std::env::temp_dir().join(format!("rooster_zfs_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mock_zpool = dir.join("zpool");
        fs::write(
            &mock_zpool,
            "#!/bin/sh\nprintf 'bpool\\t-\\nrpool\\trpool/ROOT/ubuntu\\n'\n",
        )
        .unwrap();
        let mut perms = fs::metadata(&mock_zpool).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&mock_zpool, perms).unwrap();

        let auto_ds = resolve_bootfs_from_zpool_list(&mock_zpool, &ZfsRootTarget::Auto).unwrap();
        assert_eq!(auto_ds, "rpool/ROOT/ubuntu");

        let pool_ds = resolve_bootfs_from_zpool_list(
            &mock_zpool,
            &ZfsRootTarget::Pool {
                pool: "rpool".to_string(),
            },
        )
        .unwrap();
        assert_eq!(pool_ds, "rpool/ROOT/ubuntu");

        let err = resolve_bootfs_from_zpool_list(
            &mock_zpool,
            &ZfsRootTarget::Pool {
                pool: "bpool".to_string(),
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        let _ = fs::remove_dir_all(&dir);
    }

    fn write_executable_script(path: &Path, body: &str) {
        fs::write(path, body).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    fn make_zfs_test_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rooster_zfs_test_{}_{}", std::process::id(), label));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn queries_zfs_encryption_info_variants() {
        let dir = make_zfs_test_dir("enc_info");
        let mock_zfs = dir.join("zfs");
        write_executable_script(
            &mock_zfs,
            r#"#!/bin/sh
ds="$6"
case "$ds" in
  rpool/plain)
    printf 'off\n-\nnone\nnone\n-\n'
    ;;
  rpool/avail)
    printf 'aes-256-gcm\navailable\nprompt\npassphrase\nrpool/avail\n'
    ;;
  rpool/enc/ROOT)
    printf 'aes-256-gcm\nunavailable\nprompt\npassphrase\nrpool/enc\n'
    ;;
  rpool/keyfile)
    printf 'aes-256-gcm\nunavailable\nfile:///etc/zfs/root.key\nraw\nrpool/keyfile\n'
    ;;
  *)
    exit 1
    ;;
esac
"#,
        );

        let plain = query_zfs_encryption_info(&mock_zfs, "rpool/plain")
            .unwrap()
            .unwrap();
        assert!(!plain.needs_key_load());

        let avail = query_zfs_encryption_info(&mock_zfs, "rpool/avail")
            .unwrap()
            .unwrap();
        assert!(!avail.needs_key_load());

        let child = query_zfs_encryption_info(&mock_zfs, "rpool/enc/ROOT")
            .unwrap()
            .unwrap();
        assert!(child.needs_key_load());
        assert!(child.uses_prompt());
        assert!(child.supports_prompt_fallback());
        assert_eq!(child.encryption_root, "rpool/enc");

        let keyfile = query_zfs_encryption_info(&mock_zfs, "rpool/keyfile")
            .unwrap()
            .unwrap();
        assert!(keyfile.needs_key_load());
        assert!(!keyfile.uses_prompt());
        assert!(!keyfile.supports_prompt_fallback());
        assert_eq!(keyfile.encryption_root, "rpool/keyfile");

        assert!(
            query_zfs_encryption_info(&mock_zfs, "rpool/missing")
                .unwrap()
                .is_none()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_bundled_keyfile_without_prompt() {
        let dir = make_zfs_test_dir("keyfile_ok");
        let mock_zfs = dir.join("zfs");
        let calls_log = dir.join("calls.log");
        write_executable_script(
            &mock_zfs,
            &format!(
                r#"#!/bin/sh
if [ "$1" = "get" ]; then
  printf 'aes-256-gcm\nunavailable\nfile:///etc/zfs/root.key\nraw\nrpool/ROOT\n'
  exit 0
fi
if [ "$1" = "load-key" ]; then
  printf '%s\n' "$*" > "{}"
  exit 0
fi
exit 1
"#,
                calls_log.display()
            ),
        );

        let logger = Logger::new(false);
        maybe_load_zfs_encryption_key(
            &mock_zfs,
            "rpool/ROOT",
            #[cfg(feature = "ssh")]
            None,
            #[cfg(feature = "ssh")]
            0,
            &logger,
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(&calls_log).unwrap().trim(),
            "load-key rpool/ROOT"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ssh")]
    fn has_openssh_tools() -> bool {
        Command::new("ssh")
            .arg("-V")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
            && Command::new("ssh-keygen")
                .arg("--help")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok()
    }

    #[cfg(feature = "ssh")]
    fn start_test_ssh_server(dir: &Path) -> Option<(SshUnlockServer, PathBuf)> {
        if !has_openssh_tools() {
            return None;
        }
        let host_key_path = dir.join("host_key");
        let client_key_path = dir.join("client_key");
        for p in [&host_key_path, &client_key_path] {
            let status = Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(p)
                .status()
                .unwrap();
            assert!(status.success());
        }
        let host_key =
            crate::ssh::parse_openssh_private_key(&fs::read_to_string(&host_key_path).unwrap())
                .unwrap();
        let authorized = crate::ssh::parse_authorized_keys(
            &fs::read_to_string(dir.join("client_key.pub")).unwrap(),
        );
        let server = SshUnlockServer::start(
            "127.0.0.1:0".parse().unwrap(),
            authorized,
            host_key,
            Logger::new(true),
        )
        .unwrap();
        Some((server, client_key_path))
    }

    #[cfg(feature = "ssh")]
    fn spawn_ssh_client(port: u16, key_path: &Path) -> std::process::Child {
        Command::new("ssh")
            .args([
                "-F",
                "/dev/null",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "ConnectTimeout=5",
                "-p",
                &port.to_string(),
                "-i",
                &key_path.to_string_lossy(),
                "-T",
                "root@127.0.0.1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    #[cfg(feature = "ssh")]
    #[test]
    fn coordinated_zfs_ssh_unlock_cancels_console_and_unlocks_encryption_root() {
        let dir = make_zfs_test_dir("ssh_unlock");
        let Some((server, client_key)) = start_test_ssh_server(&dir) else {
            let _ = fs::remove_dir_all(&dir);
            return;
        };
        let port = server.local_addr().port();

        let mock_zfs = dir.join("zfs");
        let args_log = dir.join("args.log");
        write_executable_script(
            &mock_zfs,
            &format!(
                r#"#!/bin/sh
if [ "$1" = "get" ]; then
  printf 'aes-256-gcm\nunavailable\nprompt\npassphrase\nrpool/enc\n'
  exit 0
fi
if [ "$1" = "load-key" ]; then
  printf '%s\n' "$*" > "{}"
  IFS= read -r pass || pass=""
  if [ "$pass" = "secret-zfs-pass" ]; then
    exit 0
  fi
  printf 'Key load error: Incorrect key provided for rpool/enc.\n' >&2
  exit 1
fi
exit 1
"#,
                args_log.display()
            ),
        );

        let saw_cancelled = std::sync::Arc::new(AtomicBool::new(false));
        let saw_cancelled_bg = std::sync::Arc::clone(&saw_cancelled);
        let mock_zfs_bg = mock_zfs.clone();

        let server_arc = std::sync::Arc::new(server);
        let server_bg = std::sync::Arc::clone(&server_arc);

        let unlock_handle = thread::spawn(move || {
            let logger = Logger::new(true);
            maybe_load_zfs_encryption_key_with_console(
                &mock_zfs_bg,
                "rpool/enc/ROOT",
                Some(&server_bg),
                0,
                &logger,
                |_prompt, cancel| {
                    while !cancel.is_cancelled() {
                        thread::sleep(Duration::from_millis(10));
                    }
                    saw_cancelled_bg.store(true, Ordering::Release);
                    Ok(PromptInput::Cancelled)
                },
            )
        });

        let mut child = spawn_ssh_client(port, &client_key);
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"wrong-pass\n").unwrap();
            stdin.flush().unwrap();
            thread::sleep(Duration::from_millis(150));
            stdin.write_all(b"secret-zfs-pass\n").unwrap();
            stdin.flush().unwrap();
        }

        unlock_handle.join().unwrap().unwrap();
        assert!(saw_cancelled.load(Ordering::Acquire));
        assert_eq!(
            fs::read_to_string(&args_log).unwrap().trim(),
            "load-key -L prompt rpool/enc"
        );

        let mut srv = std::sync::Arc::try_unwrap(server_arc)
            .unwrap_or_else(|_| panic!("server Arc still has extra references"));
        srv.finish_and_shutdown();

        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "ssh failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("Volume unlocked."));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ssh")]
    #[test]
    fn coordinated_zfs_console_unlock_while_ssh_active() {
        let dir = make_zfs_test_dir("console_unlock");
        let Some((mut server, _client_key)) = start_test_ssh_server(&dir) else {
            let _ = fs::remove_dir_all(&dir);
            return;
        };

        let mock_zfs = dir.join("zfs");
        write_executable_script(
            &mock_zfs,
            r#"#!/bin/sh
if [ "$1" = "load-key" ]; then
  IFS= read -r pass || pass=""
  [ "$pass" = "console-pass" ] && exit 0
  exit 1
fi
exit 1
"#,
        );

        let logger = Logger::new(true);
        coordinate_zfs_key_unlock_with_console(
            &mock_zfs,
            "rpool/ROOT",
            0,
            &server,
            &logger,
            |_prompt, _cancel| {
                Ok(PromptInput::Line(Zeroizing::new(
                    "console-pass".to_string(),
                )))
            },
        )
        .unwrap();

        server.finish_and_shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ssh")]
    #[test]
    fn keyfile_failure_with_passphrase_falls_back_to_ssh_prompt() {
        let dir = make_zfs_test_dir("keyfile_fallback");
        let Some((server, client_key)) = start_test_ssh_server(&dir) else {
            let _ = fs::remove_dir_all(&dir);
            return;
        };
        let port = server.local_addr().port();

        let mock_zfs = dir.join("zfs");
        write_executable_script(
            &mock_zfs,
            r#"#!/bin/sh
if [ "$1" = "get" ]; then
  printf 'aes-256-gcm\nunavailable\nfile:///missing.key\npassphrase\nrpool/ROOT\n'
  exit 0
fi
if [ "$1" = "load-key" ]; then
  if [ "$2" = "-L" ] && [ "$3" = "prompt" ]; then
    IFS= read -r pass || pass=""
    [ "$pass" = "fallback-pass" ] && exit 0
    printf 'Incorrect key\n' >&2
    exit 1
  fi
  printf 'Key file /missing.key does not exist\n' >&2
  exit 1
fi
exit 1
"#,
        );

        let server_arc = std::sync::Arc::new(server);
        let server_bg = std::sync::Arc::clone(&server_arc);
        let mock_zfs_bg = mock_zfs.clone();
        let unlock_handle = thread::spawn(move || {
            let logger = Logger::new(true);
            maybe_load_zfs_encryption_key_with_console(
                &mock_zfs_bg,
                "rpool/ROOT",
                Some(&server_bg),
                0,
                &logger,
                |_prompt, cancel| {
                    while !cancel.is_cancelled() {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Ok(PromptInput::Cancelled)
                },
            )
        });

        let mut child = spawn_ssh_client(port, &client_key);
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"fallback-pass\n").unwrap();
            stdin.flush().unwrap();
        }

        unlock_handle.join().unwrap().unwrap();
        let mut srv = std::sync::Arc::try_unwrap(server_arc)
            .unwrap_or_else(|_| panic!("server Arc still has extra references"));
        srv.finish_and_shutdown();

        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("Volume unlocked."));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "ssh")]
    #[test]
    fn headless_console_eof_exits_after_ssh_exhausts_attempts() {
        let dir = make_zfs_test_dir("eof_exhaust");
        let Some((server, client_key)) = start_test_ssh_server(&dir) else {
            let _ = fs::remove_dir_all(&dir);
            return;
        };
        let port = server.local_addr().port();

        let mock_zfs = dir.join("zfs");
        write_executable_script(
            &mock_zfs,
            r#"#!/bin/sh
if [ "$1" = "load-key" ]; then
  printf 'Incorrect key\n' >&2
  exit 1
fi
exit 1
"#,
        );

        let server_arc = std::sync::Arc::new(server);
        let server_bg = std::sync::Arc::clone(&server_arc);
        let mock_zfs_bg = mock_zfs.clone();
        let unlock_handle = thread::spawn(move || {
            let logger = Logger::new(true);
            coordinate_zfs_key_unlock_with_console(
                &mock_zfs_bg,
                "rpool/ROOT",
                0,
                &server_bg,
                &logger,
                |_prompt, _cancel| Ok(PromptInput::Eof),
            )
        });

        let mut child = spawn_ssh_client(port, &client_key);
        {
            let mut stdin = child.stdin.take().unwrap();
            for _ in 0..5 {
                let _ = stdin.write_all(b"bad-pass\n");
                let _ = stdin.flush();
                thread::sleep(Duration::from_millis(60));
            }
        }

        let err = unlock_handle.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let mut srv = std::sync::Arc::try_unwrap(server_arc)
            .unwrap_or_else(|_| panic!("server Arc still has extra references"));
        srv.finish_and_shutdown();
        let _ = child.wait();
        let _ = fs::remove_dir_all(&dir);
    }
}
