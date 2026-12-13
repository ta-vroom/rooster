use crate::fs;
use crate::log::Logger;
use crate::switch_root;
use rooster_common::cmdline::{BootParams, parse_cmdline};
use rooster_common::config::InitConfig;
use std::fs as stdfs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::thread;
use std::time::Duration;

pub fn is_emergency_shell_enabled(params: &BootParams, config: &InitConfig) -> bool {
    params
        .emergency_shell
        .unwrap_or(config.emergency_shell_enabled())
}

fn join_under_root(root_prefix: &Path, abs_path: &str) -> PathBuf {
    if root_prefix == Path::new("/") {
        PathBuf::from(abs_path)
    } else {
        root_prefix.join(abs_path.trim_start_matches('/'))
    }
}

fn is_executable_file(path: &Path) -> bool {
    stdfs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

pub fn resolve_shell_invocation(
    configured_busybox: Option<&str>,
    root_prefix: &Path,
) -> Option<(PathBuf, Vec<String>)> {
    if let Some(configured) = configured_busybox {
        let candidate = join_under_root(root_prefix, configured);
        if is_executable_file(&candidate) {
            let is_busybox = candidate
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains("busybox"));
            let args = if is_busybox {
                vec!["sh".to_string()]
            } else {
                Vec::new()
            };
            return Some((candidate, args));
        }
    }

    for (rel_or_abs, is_busybox) in [
        ("/bin/sh", false),
        ("/bin/busybox", true),
        ("/usr/bin/sh", false),
        ("/usr/bin/busybox", true),
        ("/sbin/busybox", true),
        ("/usr/sbin/busybox", true),
    ] {
        let candidate = join_under_root(root_prefix, rel_or_abs);
        if is_executable_file(&candidate) {
            let args = if is_busybox {
                vec!["sh".to_string()]
            } else {
                Vec::new()
            };
            return Some((candidate, args));
        }
    }

    None
}

pub fn is_newroot_mounted(root_path: &Path, newroot_path: &Path) -> bool {
    let Ok(root_meta) = stdfs::metadata(root_path) else {
        return false;
    };
    let Ok(newroot_meta) = stdfs::metadata(newroot_path) else {
        return false;
    };
    root_meta.dev() != newroot_meta.dev()
}

fn write_shell_banner(reason: &str, attach_console: bool) {
    let banner = format!(
        "\nRooster emergency shell\nBoot failed: {reason}\nMount the real root filesystem on /newroot and exit 0 to continue booting,\nor run `reboot -f` / `poweroff -f`.\n\n"
    );
    if attach_console
        && let Ok(mut console) = stdfs::OpenOptions::new().write(true).open("/dev/console")
    {
        let _ = console.write_all(banner.as_bytes());
        let _ = console.flush();
        return;
    }
    let mut err = io::stderr();
    let _ = err.write_all(banner.as_bytes());
    let _ = err.flush();
}

pub fn spawn_emergency_shell_with_opts(
    reason: &str,
    config: &InitConfig,
    root_prefix: &Path,
    attach_console: bool,
    logger: &Logger,
) -> io::Result<ExitStatus> {
    let Some((program, args)) = resolve_shell_invocation(
        config
            .emergency_shell
            .as_ref()
            .and_then(|e| e.busybox.as_deref()),
        root_prefix,
    ) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no executable shell or busybox binary found in initramfs",
        ));
    };

    logger.debug(&format!(
        "spawning emergency shell: {} {:?}",
        program.display(),
        args
    ));
    write_shell_banner(reason, attach_console);

    let term = std::env::var_os("TERM").unwrap_or_else(|| "linux".into());
    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .env("PATH", "/bin:/sbin:/usr/bin:/usr/sbin")
        .env("HOME", "/")
        .env("TERM", term)
        .env("PS1", "(rooster-rescue) # ");

    if attach_console {
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setsid();
                let fd = libc::open(c"/dev/console".as_ptr(), libc::O_RDWR);
                if fd >= 0 {
                    let _ = libc::dup2(fd, 0);
                    let _ = libc::dup2(fd, 1);
                    let _ = libc::dup2(fd, 2);
                    if fd > 2 {
                        libc::close(fd);
                    }
                    let _ = libc::ioctl(0, libc::TIOCSCTTY as _, 1);
                }
                for sig in [
                    libc::SIGINT,
                    libc::SIGQUIT,
                    libc::SIGTSTP,
                    libc::SIGTTIN,
                    libc::SIGTTOU,
                    libc::SIGCHLD,
                ] {
                    libc::signal(sig, libc::SIG_DFL);
                }
                Ok(())
            });
        }
    }

    cmd.status()
}

pub fn handle_boot_failure(err: &io::Error) -> ! {
    let logger = Logger::new(true);
    logger.error(&format!("boot failed: {err}"));

    if std::process::id() != 1 {
        std::process::exit(1);
    }

    let _ = fs::mount_virtual_filesystems();
    let config = crate::read_init_config();
    let cmdline_str = stdfs::read_to_string("/proc/cmdline").unwrap_or_default();
    let params = parse_cmdline(&cmdline_str);

    if is_emergency_shell_enabled(&params, &config) {
        logger.warn("dropping into emergency shell");
        match spawn_emergency_shell_with_opts(
            &err.to_string(),
            &config,
            Path::new("/"),
            true,
            &logger,
        ) {
            Ok(status) => {
                logger.info(&format!("emergency shell exited ({status})"));
                if status.success() && is_newroot_mounted(Path::new("/"), Path::new("/newroot")) {
                    let init_rel = params.init.trim_start_matches('/');
                    let init_target = Path::new("/newroot").join(init_rel);
                    if !init_rel.is_empty() && stdfs::symlink_metadata(&init_target).is_ok() {
                        logger.info(&format!(
                            "detected mounted /newroot; attempting switch_root to {}",
                            params.init
                        ));
                        let init_args = vec![params.init.clone()];
                        if let Err(sw_err) =
                            switch_root::switch_root("/newroot", &params.init, &init_args)
                        {
                            logger.error(&format!(
                                "switch_root after emergency shell failed: {sw_err}"
                            ));
                        }
                    } else {
                        logger.warn(&format!(
                            "/newroot is mounted, but {} was not found inside it",
                            params.init
                        ));
                    }
                }
            }
            Err(shell_err) => {
                logger.error(&format!("failed to start emergency shell: {shell_err}"));
            }
        }
    }

    // Avoid instant kernel panic so error output remains readable on console.
    loop {
        thread::sleep(Duration::from_secs(60));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rooster_common::config::EmergencyShellConfig;

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rooster_shell_test_{prefix}_{}",
            std::process::id()
        ));
        let _ = stdfs::remove_dir_all(&dir);
        stdfs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn emergency_shell_enabled_precedence() {
        let mut cfg = InitConfig::default();
        assert!(!is_emergency_shell_enabled(&parse_cmdline(""), &cfg));
        assert!(is_emergency_shell_enabled(&parse_cmdline("rd.shell"), &cfg));
        assert!(is_emergency_shell_enabled(
            &parse_cmdline("rooster.shell=1"),
            &cfg
        ));

        cfg.emergency_shell = Some(EmergencyShellConfig::default());
        assert!(is_emergency_shell_enabled(&parse_cmdline(""), &cfg));
        assert!(!is_emergency_shell_enabled(
            &parse_cmdline("rd.shell=0"),
            &cfg
        ));
        assert!(!is_emergency_shell_enabled(
            &parse_cmdline("rooster.shell=false"),
            &cfg
        ));
        assert!(is_emergency_shell_enabled(
            &parse_cmdline("rd.shell=0 rooster.shell=1"),
            &cfg
        ));
    }

    #[test]
    fn resolve_shell_invocation_prefers_configured_and_falls_back() {
        let root = make_temp_dir("resolve");
        assert_eq!(resolve_shell_invocation(None, &root), None);

        // Non-executable file is ignored.
        stdfs::create_dir_all(root.join("bin")).unwrap();
        let non_exec = root.join("bin/busybox");
        stdfs::write(&non_exec, b"#!/bin/sh\n").unwrap();
        stdfs::set_permissions(&non_exec, stdfs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(resolve_shell_invocation(Some("/bin/busybox"), &root), None);

        // Executable configured busybox passes "sh" subcommand.
        stdfs::set_permissions(&non_exec, stdfs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            resolve_shell_invocation(Some("/bin/busybox"), &root),
            Some((non_exec.clone(), vec!["sh".to_string()]))
        );

        // Fallback to /bin/busybox when configured path is missing.
        assert_eq!(
            resolve_shell_invocation(Some("/missing/sh"), &root),
            Some((non_exec, vec!["sh".to_string()]))
        );

        // /bin/sh takes precedence in fallback order over /bin/busybox.
        let bin_sh = root.join("bin/sh");
        stdfs::write(&bin_sh, b"#!/bin/sh\n").unwrap();
        stdfs::set_permissions(&bin_sh, stdfs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            resolve_shell_invocation(None, &root),
            Some((bin_sh, Vec::new()))
        );

        let _ = stdfs::remove_dir_all(&root);
    }

    #[test]
    fn is_newroot_mounted_same_fs_is_false() {
        let root = make_temp_dir("mountcheck");
        let sub = root.join("newroot");
        stdfs::create_dir_all(&sub).unwrap();
        assert!(!is_newroot_mounted(&root, &sub));
        assert!(!is_newroot_mounted(&root, &root.join("missing")));
        let _ = stdfs::remove_dir_all(&root);
    }

    #[test]
    fn spawn_emergency_shell_executes_script() {
        let root = make_temp_dir("spawn");
        stdfs::create_dir_all(root.join("bin")).unwrap();
        let marker = root.join("ran.txt");
        let script = root.join("bin/sh");
        stdfs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf '%s|%s' \"$HOME\" \"$PATH\" > {}\n",
                marker.display()
            ),
        )
        .unwrap();
        stdfs::set_permissions(&script, stdfs::Permissions::from_mode(0o755)).unwrap();

        let cfg = InitConfig {
            emergency_shell: Some(EmergencyShellConfig {
                enable: true,
                busybox: None,
            }),
            ..InitConfig::default()
        };
        let logger = Logger::new(false);
        let status =
            spawn_emergency_shell_with_opts("test failure", &cfg, &root, false, &logger).unwrap();
        assert!(status.success());
        assert_eq!(
            stdfs::read_to_string(&marker).unwrap(),
            "/|/bin:/sbin:/usr/bin:/usr/sbin"
        );

        let _ = stdfs::remove_dir_all(&root);
    }
}
