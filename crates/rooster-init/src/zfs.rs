use crate::log::Logger;
use crate::modules::{KernelBackend, ModuleLoader};
use crate::syscall;
use rooster_common::cmdline::{BootParams, RootSpec};
use rooster_common::config::InitConfig;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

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
    while !dev_zfs.exists() {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "/dev/zfs not found (is the zfs kernel module loaded or built in?)",
            ));
        }
        thread::sleep(Duration::from_millis(25));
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

fn maybe_load_zfs_encryption_key(zfs_bin: &Path, dataset: &str, logger: &Logger) -> io::Result<()> {
    let output = Command::new(zfs_bin)
        .args(["get", "-H", "-o", "value", "encryption,keystatus", dataset])
        .output()?;
    if !output.status.success() {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines().map(str::trim);
    let encryption = lines.next().unwrap_or("off");
    let keystatus = lines.next().unwrap_or("-");
    if encryption != "off" && encryption != "-" && keystatus == "unavailable" {
        logger.info(&format!("loading ZFS encryption key for {dataset}"));
        let status = Command::new(zfs_bin)
            .args(["load-key", dataset])
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()?;
        if !status.success() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("zfs load-key {dataset} failed with {status}"),
            ));
        }
    }
    Ok(())
}

pub fn mount_zfs_root(
    target: &ZfsRootTarget,
    params: &BootParams,
    config: &InitConfig,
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
        maybe_load_zfs_encryption_key(&zfs_bin, &dataset, logger)?;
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
}
