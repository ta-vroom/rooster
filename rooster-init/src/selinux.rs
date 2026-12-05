use crate::log::Logger;
use crate::syscall;
use rooster_common::cmdline::BootParams;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

const MAX_AUTORELABEL_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelinuxMode {
    Enforcing,
    Permissive,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelinuxConfig {
    pub mode: SelinuxMode,
    pub policy_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetfilesInvocation {
    Chroot {
        bin_in_root: String,
        args: Vec<String>,
    },
    Host {
        bin: PathBuf,
        args: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelabelPlan {
    pub policy_type: String,
    pub marker_path: PathBuf,
    pub invocation: SetfilesInvocation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelabelOutcome {
    Skipped,
    Relabeled,
    Failed,
}

fn strip_unquoted_comment(val: &str) -> &str {
    let mut quote: Option<char> = None;
    for (idx, ch) in val.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '#' => return &val[..idx],
            None => {}
        }
    }
    val
}

fn unquote_value(raw: &str) -> &str {
    let trimmed = strip_unquoted_comment(raw).trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn is_valid_policy_type(policy: &str) -> bool {
    !policy.is_empty()
        && !policy.contains('/')
        && !policy.contains('\\')
        && !policy.contains("..")
        && !policy.contains('\0')
}

pub fn parse_selinux_config(content: &str) -> Option<SelinuxConfig> {
    let mut mode: Option<SelinuxMode> = None;
    let mut policy_type: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = unquote_value(raw_val);

        match key {
            "SELINUX" => {
                mode = if val.eq_ignore_ascii_case("enforcing") {
                    Some(SelinuxMode::Enforcing)
                } else if val.eq_ignore_ascii_case("permissive") {
                    Some(SelinuxMode::Permissive)
                } else if val.eq_ignore_ascii_case("disabled") {
                    Some(SelinuxMode::Disabled)
                } else {
                    None
                };
            }
            "SELINUXTYPE" => {
                if !is_valid_policy_type(val) {
                    return None;
                }
                policy_type = Some(val.to_string());
            }
            _ => {}
        }
    }

    let mode = mode?;
    let policy_type = policy_type.unwrap_or_else(|| "targeted".to_string());
    if !is_valid_policy_type(&policy_type) {
        return None;
    }

    Some(SelinuxConfig { mode, policy_type })
}

pub fn parse_autorelabel_flags(content: &str, debug: bool) -> Vec<String> {
    let mut flags = vec!["-F".to_string()];

    for tok in content.split_whitespace() {
        if matches!(tok, "-v" | "-p" | "-d") && !flags.iter().any(|f| f == tok) {
            flags.push(tok.to_string());
        }
    }

    if debug && !flags.iter().any(|f| f == "-v") {
        flags.push("-v".to_string());
    }

    flags
}

fn read_autorelabel_contents(marker_path: &Path) -> String {
    let Ok(file) = File::open(marker_path) else {
        return String::new();
    };
    let mut buf = Vec::new();
    if file
        .take(MAX_AUTORELABEL_BYTES as u64)
        .read_to_end(&mut buf)
        .is_err()
    {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn build_common_args(flags: &[String]) -> Vec<String> {
    let mut args = flags.to_vec();
    args.push("-m".to_string());
    for excl in ["/proc", "/sys", "/dev", "/run"] {
        args.push("-e".to_string());
        args.push(excl.to_string());
    }
    args
}

pub fn plan_relabel(
    newroot: &Path,
    initramfs_bins: &[&Path],
    params: &BootParams,
    debug: bool,
    logger: &Logger,
) -> Option<RelabelPlan> {
    if !params.selinux {
        logger.debug("skipping SELinux relabeling (selinux=0)");
        return None;
    }
    if params.selinux_relabel == Some(false) {
        logger.debug("skipping SELinux relabeling (autorelabel disabled on cmdline)");
        return None;
    }

    let marker_path = newroot.join(".autorelabel");
    let marker_exists = fs::symlink_metadata(&marker_path).is_ok();
    if !marker_exists && params.selinux_relabel != Some(true) {
        return None;
    }

    let config_path = newroot.join("etc/selinux/config");
    let config_raw = match fs::read_to_string(&config_path) {
        Ok(s) => s,
        Err(e) => {
            logger.warn(&format!(
                "SELinux relabeling skipped: failed to read {}: {e}",
                config_path.display()
            ));
            return None;
        }
    };

    let Some(cfg) = parse_selinux_config(&config_raw) else {
        logger.warn(&format!(
            "SELinux relabeling skipped: invalid {}",
            config_path.display()
        ));
        return None;
    };

    if cfg.mode == SelinuxMode::Disabled {
        logger.info("SELinux is disabled in /etc/selinux/config; skipping relabeling");
        return None;
    }

    let rel_fc = format!(
        "etc/selinux/{}/contexts/files/file_contexts",
        cfg.policy_type
    );
    let fc_path = newroot.join(&rel_fc);
    if !fc_path.is_file() {
        logger.warn(&format!(
            "SELinux relabeling skipped: file_contexts not found at {}",
            fc_path.display()
        ));
        return None;
    }

    let marker_content = if marker_exists {
        read_autorelabel_contents(&marker_path)
    } else {
        String::new()
    };
    let flags = parse_autorelabel_flags(&marker_content, debug);

    if let Some(bin_in_root) = ["/usr/sbin/setfiles", "/sbin/setfiles"]
        .into_iter()
        .find(|rel| newroot.join(rel.trim_start_matches('/')).is_file())
    {
        let mut args = build_common_args(&flags);
        args.push(format!("/{rel_fc}"));
        args.push("/".to_string());
        return Some(RelabelPlan {
            policy_type: cfg.policy_type,
            marker_path,
            invocation: SetfilesInvocation::Chroot {
                bin_in_root: bin_in_root.to_string(),
                args,
            },
        });
    }

    if let Some(&host_bin) = initramfs_bins.iter().find(|p| p.is_file()) {
        let newroot_str = newroot.to_string_lossy().into_owned();
        let mut args = build_common_args(&flags);
        args.push("-r".to_string());
        args.push(newroot_str.clone());
        args.push(fc_path.to_string_lossy().into_owned());
        args.push(newroot_str);
        return Some(RelabelPlan {
            policy_type: cfg.policy_type,
            marker_path,
            invocation: SetfilesInvocation::Host {
                bin: host_bin.to_path_buf(),
                args,
            },
        });
    }

    logger.warn("SELinux relabeling skipped: setfiles binary not found in rootfs or initramfs");
    None
}

struct RwRemountGuard {
    target: String,
    orig_flags: libc::c_ulong,
    remounted: bool,
}

impl RwRemountGuard {
    fn acquire(target: &str, orig_flags: libc::c_ulong) -> io::Result<Self> {
        let rdonly = libc::MS_RDONLY as libc::c_ulong;
        if (orig_flags & rdonly) == 0 {
            return Ok(Self {
                target: target.to_string(),
                orig_flags,
                remounted: false,
            });
        }

        let rw_flags = (orig_flags & !rdonly) | (libc::MS_REMOUNT as libc::c_ulong);
        syscall::mount(None, target, None, rw_flags, None)?;
        Ok(Self {
            target: target.to_string(),
            orig_flags,
            remounted: true,
        })
    }
}

impl Drop for RwRemountGuard {
    fn drop(&mut self) {
        if self.remounted {
            unsafe {
                libc::sync();
            }
            let restore_flags = self.orig_flags | (libc::MS_REMOUNT as libc::c_ulong);
            let _ = syscall::mount(None, &self.target, None, restore_flags, None);
        }
    }
}

struct TempBindMounts {
    mounted_targets: Vec<String>,
}

impl TempBindMounts {
    fn mount_for_chroot(newroot: &Path, logger: &Logger) -> Self {
        let mut mounted_targets = Vec::new();
        for dir in ["proc", "sys", "dev"] {
            let src = format!("/{dir}");
            let dst = newroot.join(dir);
            if !Path::new(&src).is_dir() || !dst.is_dir() {
                continue;
            }
            let dst_str = dst.to_string_lossy().into_owned();
            match syscall::mount(
                Some(&src),
                &dst_str,
                None,
                libc::MS_BIND as libc::c_ulong,
                None,
            ) {
                Ok(()) => mounted_targets.push(dst_str),
                Err(e) => {
                    logger.debug(&format!("failed to bind-mount {src} -> {dst_str}: {e}"));
                }
            }
        }
        Self { mounted_targets }
    }
}

impl Drop for TempBindMounts {
    fn drop(&mut self) {
        for target in self.mounted_targets.drain(..).rev() {
            let _ = syscall::umount2(&target, libc::MNT_DETACH);
        }
    }
}

pub fn execute_setfiles(newroot: &Path, invocation: &SetfilesInvocation) -> io::Result<ExitStatus> {
    match invocation {
        SetfilesInvocation::Chroot { bin_in_root, args } => {
            let newroot_str = newroot.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 newroot path")
            })?;
            let c_newroot = CString::new(newroot_str).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "interior NUL in newroot")
            })?;
            let c_slash = CString::new("/").expect("static slash CString");

            let mut cmd = Command::new(bin_in_root);
            cmd.args(args);
            unsafe {
                cmd.pre_exec(move || {
                    if libc::chroot(c_newroot.as_ptr()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::chdir(c_slash.as_ptr()) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            cmd.status()
        }
        SetfilesInvocation::Host { bin, args } => Command::new(bin).args(args).status(),
    }
}

fn run_relabel_plan(newroot: &Path, plan: &RelabelPlan, logger: &Logger) -> RelabelOutcome {
    logger.info(&format!(
        "running SELinux first-boot relabeling (policy={})",
        plan.policy_type
    ));

    match execute_setfiles(newroot, &plan.invocation) {
        Ok(status) if status.success() => {
            if let Err(e) = fs::remove_file(&plan.marker_path)
                && e.kind() != io::ErrorKind::NotFound
            {
                logger.warn(&format!(
                    "failed to remove {}: {e}",
                    plan.marker_path.display()
                ));
            }
            unsafe {
                libc::sync();
            }
            logger.info("SELinux first-boot relabeling completed");
            RelabelOutcome::Relabeled
        }
        Ok(status) => {
            logger.warn(&format!(
                "SELinux relabeling failed with status {status}; keeping {}",
                plan.marker_path.display()
            ));
            RelabelOutcome::Failed
        }
        Err(e) => {
            logger.warn(&format!(
                "failed to execute setfiles: {e}; keeping {}",
                plan.marker_path.display()
            ));
            RelabelOutcome::Failed
        }
    }
}

pub fn relabel_if_needed(
    newroot: &str,
    root_mount_flags: libc::c_ulong,
    params: &BootParams,
    debug: bool,
    logger: &Logger,
) -> RelabelOutcome {
    let newroot_path = Path::new(newroot);
    let initramfs_bins = [Path::new("/usr/sbin/setfiles"), Path::new("/sbin/setfiles")];

    let Some(plan) = plan_relabel(newroot_path, &initramfs_bins, params, debug, logger) else {
        return RelabelOutcome::Skipped;
    };

    let _rw_guard = match RwRemountGuard::acquire(newroot, root_mount_flags) {
        Ok(g) => g,
        Err(e) => {
            logger.warn(&format!(
                "SELinux relabeling skipped: failed to remount {newroot} read-write: {e}"
            ));
            return RelabelOutcome::Failed;
        }
    };

    let _bind_guard = match &plan.invocation {
        SetfilesInvocation::Chroot { .. } => {
            Some(TempBindMounts::mount_for_chroot(newroot_path, logger))
        }
        SetfilesInvocation::Host { .. } => None,
    };

    run_relabel_plan(newroot_path, &plan, logger)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rooster_common::cmdline::parse_cmdline;
    use std::os::unix::fs::PermissionsExt;

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rooster_selinux_test_{}_{}",
            std::process::id(),
            label
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup_selinux_tree(root: &Path, config_body: &str, with_file_contexts: bool) {
        fs::create_dir_all(root.join("etc/selinux")).unwrap();
        fs::write(root.join("etc/selinux/config"), config_body).unwrap();
        if with_file_contexts {
            let fc_dir = root.join("etc/selinux/targeted/contexts/files");
            fs::create_dir_all(&fc_dir).unwrap();
            fs::write(
                fc_dir.join("file_contexts"),
                "/.* system_u:object_r:default_t:s0\n",
            )
            .unwrap();
        }
    }

    #[test]
    fn parse_selinux_config_variants() {
        let cfg = parse_selinux_config(
            "# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted # inline comment\n",
        )
        .unwrap();
        assert_eq!(cfg.mode, SelinuxMode::Enforcing);
        assert_eq!(cfg.policy_type, "targeted");

        let quoted = parse_selinux_config("SELINUX=\"Permissive\"\nSELINUXTYPE='mls'\n").unwrap();
        assert_eq!(quoted.mode, SelinuxMode::Permissive);
        assert_eq!(quoted.policy_type, "mls");

        let default_type = parse_selinux_config("SELINUX=disabled\n").unwrap();
        assert_eq!(default_type.mode, SelinuxMode::Disabled);
        assert_eq!(default_type.policy_type, "targeted");

        assert!(parse_selinux_config("SELINUXTYPE=targeted\n").is_none());
        assert!(parse_selinux_config("SELINUX=unknown\n").is_none());
        assert!(parse_selinux_config("SELINUX=enforcing\nSELINUXTYPE=../evil\n").is_none());
        assert!(parse_selinux_config("SELINUX=enforcing\nSELINUXTYPE=foo/bar\n").is_none());
        assert!(parse_selinux_config("SELINUX=enforcing\nSELINUXTYPE=foo\\bar\n").is_none());
        assert!(parse_selinux_config("SELINUX=enforcing\nSELINUXTYPE=\n").is_none());
    }

    #[test]
    fn parse_autorelabel_flags_sanitizes() {
        assert_eq!(parse_autorelabel_flags("", false), vec!["-F"]);
        assert_eq!(parse_autorelabel_flags("", true), vec!["-F", "-v"]);
        assert_eq!(
            parse_autorelabel_flags("-v -p --evil /etc/shadow -v -d\n", true),
            vec!["-F", "-v", "-p", "-d"]
        );
    }

    #[test]
    fn plan_relabel_conditions_and_paths() {
        let dir = make_temp_dir("plan");
        let newroot = dir.join("newroot");
        setup_selinux_tree(&newroot, "SELINUX=permissive\nSELINUXTYPE=targeted\n", true);
        let logger = Logger::new(false);

        // No marker and no cmdline flag -> None
        let default_params = parse_cmdline("root=/dev/vda1");
        assert!(plan_relabel(&newroot, &[], &default_params, false, &logger).is_none());

        // Host fallback binary when rootfs has no setfiles
        let host_bin = dir.join("host_setfiles");
        fs::write(&host_bin, b"#!/bin/sh\n").unwrap();

        // Trigger via cmdline autorelabel without marker
        let cmd_params = parse_cmdline("autorelabel");
        let plan_host =
            plan_relabel(&newroot, &[host_bin.as_path()], &cmd_params, false, &logger).unwrap();
        match &plan_host.invocation {
            SetfilesInvocation::Host { bin, args } => {
                assert_eq!(bin, &host_bin);
                assert_eq!(
                    args,
                    &vec![
                        "-F".to_string(),
                        "-m".to_string(),
                        "-e".to_string(),
                        "/proc".to_string(),
                        "-e".to_string(),
                        "/sys".to_string(),
                        "-e".to_string(),
                        "/dev".to_string(),
                        "-e".to_string(),
                        "/run".to_string(),
                        "-r".to_string(),
                        newroot.to_string_lossy().into_owned(),
                        newroot
                            .join("etc/selinux/targeted/contexts/files/file_contexts")
                            .to_string_lossy()
                            .into_owned(),
                        newroot.to_string_lossy().into_owned(),
                    ]
                );
            }
            other => panic!("expected Host invocation, got {other:?}"),
        }

        // Create marker with flags and rootfs setfiles -> prefers Chroot
        fs::write(newroot.join(".autorelabel"), "-p -v\n").unwrap();
        fs::create_dir_all(newroot.join("usr/sbin")).unwrap();
        fs::write(newroot.join("usr/sbin/setfiles"), b"#!/bin/sh\n").unwrap();

        let plan_chroot = plan_relabel(
            &newroot,
            &[host_bin.as_path()],
            &default_params,
            false,
            &logger,
        )
        .unwrap();
        assert_eq!(
            plan_chroot.invocation,
            SetfilesInvocation::Chroot {
                bin_in_root: "/usr/sbin/setfiles".to_string(),
                args: vec![
                    "-F".to_string(),
                    "-p".to_string(),
                    "-v".to_string(),
                    "-m".to_string(),
                    "-e".to_string(),
                    "/proc".to_string(),
                    "-e".to_string(),
                    "/sys".to_string(),
                    "-e".to_string(),
                    "/dev".to_string(),
                    "-e".to_string(),
                    "/run".to_string(),
                    "/etc/selinux/targeted/contexts/files/file_contexts".to_string(),
                    "/".to_string(),
                ],
            }
        );

        // selinux=0 skips even with marker
        assert!(
            plan_relabel(
                &newroot,
                &[host_bin.as_path()],
                &parse_cmdline("selinux=0"),
                false,
                &logger
            )
            .is_none()
        );

        // autorelabel=0 skips even with marker
        assert!(
            plan_relabel(
                &newroot,
                &[host_bin.as_path()],
                &parse_cmdline("autorelabel=0"),
                false,
                &logger
            )
            .is_none()
        );

        // SELINUX=disabled in config skips
        fs::write(
            newroot.join("etc/selinux/config"),
            "SELINUX=disabled\nSELINUXTYPE=targeted\n",
        )
        .unwrap();
        assert!(
            plan_relabel(
                &newroot,
                &[host_bin.as_path()],
                &default_params,
                false,
                &logger
            )
            .is_none()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn execute_relabel_plan_marker_lifecycle() {
        let dir = make_temp_dir("exec");
        let newroot = dir.join("newroot");
        setup_selinux_tree(&newroot, "SELINUX=enforcing\nSELINUXTYPE=targeted\n", true);
        let logger = Logger::new(false);

        let args_dump = dir.join("args.txt");
        let mock_bin = dir.join("mock_setfiles.sh");
        fs::write(
            &mock_bin,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nexit 0\n",
                args_dump.display()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&mock_bin).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&mock_bin, perms).unwrap();

        fs::write(newroot.join(".autorelabel"), "-p\n").unwrap();
        let plan = plan_relabel(
            &newroot,
            &[mock_bin.as_path()],
            &parse_cmdline("root=/dev/vda1"),
            true,
            &logger,
        )
        .unwrap();

        let outcome = run_relabel_plan(&newroot, &plan, &logger);
        assert_eq!(outcome, RelabelOutcome::Relabeled);
        assert!(!newroot.join(".autorelabel").exists());
        let recorded = fs::read_to_string(&args_dump).unwrap();
        assert!(recorded.lines().any(|l| l == "-F"));
        assert!(recorded.lines().any(|l| l == "-p"));
        assert!(recorded.lines().any(|l| l == "-v"));

        // Non-zero exit keeps .autorelabel intact
        fs::write(&mock_bin, "#!/bin/sh\nexit 2\n").unwrap();
        fs::write(newroot.join(".autorelabel"), "").unwrap();
        let plan_fail = plan_relabel(
            &newroot,
            &[mock_bin.as_path()],
            &parse_cmdline("root=/dev/vda1"),
            false,
            &logger,
        )
        .unwrap();
        let outcome_fail = run_relabel_plan(&newroot, &plan_fail, &logger);
        assert_eq!(outcome_fail, RelabelOutcome::Failed);
        assert!(newroot.join(".autorelabel").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
