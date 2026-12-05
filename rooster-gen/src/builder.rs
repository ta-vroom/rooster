use crate::host::{detect_host_info, detect_kernel_version};
use crate::modules::{default_modules_dir, read_decompressed_module, select_modules};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use rooster_common::config::{Compression, GeneratorConfig, InitConfig};
use rooster_common::cpio::{CpioEntry, CpioWriter, read_cpio_entries};
use rooster_common::features::parse_init_features_from_binary;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub output: PathBuf,
    pub init_bin: PathBuf,
    pub kernel: Option<String>,
    pub modules_dir: Option<PathBuf>,
    pub config: GeneratorConfig,
}

#[derive(Debug, Clone)]
pub struct BuildStats {
    pub output: PathBuf,
    pub compression: Compression,
    pub module_count: usize,
    pub entry_count: usize,
    pub cpio_bytes: usize,
    pub output_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct InspectReport {
    pub compression: Compression,
    pub file_bytes: u64,
    pub cpio_bytes: usize,
    pub entries: Vec<CpioEntry>,
    pub init_config: Option<InitConfig>,
    pub init_features: Option<Vec<String>>,
}

fn validate_init_features(
    init_bin: &Path,
    init_data: &[u8],
    config: &GeneratorConfig,
    network_enabled: bool,
) -> io::Result<()> {
    let Some(features) = parse_init_features_from_binary(init_data) else {
        return Ok(());
    };

    let mut required = Vec::new();
    if config.ssh.enable {
        required.push("ssh");
    }
    if network_enabled {
        required.push("net");
    }
    if config.ab.enable {
        required.push("ab");
    }
    if config.verity.enable
        || config.verity.root_hash.is_some()
        || config.ab.slot_a.root_hash.is_some()
        || config.ab.slot_b.root_hash.is_some()
    {
        required.push("verity");
    }

    let missing: Vec<&str> = required
        .into_iter()
        .filter(|req| !features.iter().any(|f| f == req))
        .collect();
    if !missing.is_empty() {
        let compiled = if features.is_empty() {
            "none".to_string()
        } else {
            features.join(", ")
        };
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "init binary {} is missing required feature(s) [{}] for this configuration (compiled features: [{}])",
                init_bin.display(),
                missing.join(", "),
                compiled
            ),
        ));
    }

    Ok(())
}

fn ensure_cpio_parent_dirs<W: Write>(
    writer: &mut CpioWriter<W>,
    created_dirs: &mut HashSet<String>,
    rel_file_path: &str,
) -> io::Result<()> {
    let trimmed = rel_file_path.trim_start_matches('/');
    let mut parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() <= 1 {
        return Ok(());
    }
    parts.pop(); // drop filename
    let mut accum = String::new();
    for part in parts {
        if part.is_empty() {
            continue;
        }
        if !accum.is_empty() {
            accum.push('/');
        }
        accum.push_str(part);
        if created_dirs.insert(accum.clone()) {
            writer.add_dir(&accum, 0o755)?;
        }
    }
    Ok(())
}

fn add_dir_once<W: Write>(
    writer: &mut CpioWriter<W>,
    created_dirs: &mut HashSet<String>,
    dir: &str,
    mode: u32,
) -> io::Result<()> {
    let trimmed = dir.trim_start_matches('/').trim_end_matches('/');
    if created_dirs.insert(trimmed.to_string()) {
        writer.add_dir(trimmed, mode)?;
    }
    Ok(())
}

pub fn build_image(opts: &BuildOptions) -> io::Result<BuildStats> {
    let modules_dir = match &opts.modules_dir {
        Some(dir) => dir.clone(),
        None => {
            let kver = match &opts.kernel {
                Some(k) => k.clone(),
                None => detect_kernel_version()?,
            };
            default_modules_dir(&kver)
        }
    };

    if !modules_dir.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "kernel modules directory not found: {}",
                modules_dir.display()
            ),
        ));
    }

    let init_data = fs::read(&opts.init_bin).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "failed to read init binary {}: {e}",
                opts.init_bin.display()
            ),
        )
    })?;

    let network_enabled = opts.config.network.enable || opts.config.ssh.enable;
    let verity_enabled = opts.config.verity.enable || opts.config.ab.enable;

    validate_init_features(&opts.init_bin, &init_data, &opts.config, network_enabled)?;

    let host = detect_host_info();
    let selection = select_modules(
        &modules_dir,
        opts.config.universal,
        network_enabled,
        verity_enabled,
        &opts.config.modules,
        &opts.config.modules_force_load,
        &host,
    )?;

    let mut raw_cpio = Vec::new();
    let mut entry_count = 0usize;
    let cpio_bytes = {
        let mut writer = CpioWriter::new(&mut raw_cpio);
        let mut created_dirs = HashSet::new();

        for (dir, mode) in [
            ("dev", 0o755),
            ("proc", 0o555),
            ("sys", 0o555),
            ("run", 0o755),
            ("newroot", 0o755),
            ("etc", 0o755),
            ("usr", 0o755),
            ("usr/lib", 0o755),
            ("usr/lib/modules", 0o755),
        ] {
            add_dir_once(&mut writer, &mut created_dirs, dir, mode)?;
            entry_count += 1;
        }

        writer.add_file("init", 0o755, &init_data)?;
        entry_count += 1;

        let mut init_network = opts.config.network.clone();
        init_network.enable = network_enabled;

        let mut init_ssh = opts.config.ssh.clone();
        if let Some(ref auth_path) = opts.config.ssh.authorized_keys {
            let data = fs::read(auth_path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("failed to read SSH authorized_keys {auth_path}: {e}"),
                )
            })?;
            let archive_path = "etc/rooster/authorized_keys";
            ensure_cpio_parent_dirs(&mut writer, &mut created_dirs, archive_path)?;
            writer.add_file(archive_path, 0o600, &data)?;
            entry_count += 1;
            init_ssh.authorized_keys = Some(format!("/{archive_path}"));
        }
        if let Some(ref host_key_path) = opts.config.ssh.host_key {
            let data = fs::read(host_key_path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("failed to read SSH host_key {host_key_path}: {e}"),
                )
            })?;
            let archive_path = "etc/rooster/ssh_host_key";
            ensure_cpio_parent_dirs(&mut writer, &mut created_dirs, archive_path)?;
            writer.add_file(archive_path, 0o600, &data)?;
            entry_count += 1;
            init_ssh.host_key = Some(format!("/{archive_path}"));
        }

        let init_cfg = InitConfig {
            modules_force_load: opts.config.modules_force_load.clone(),
            builtin_modules: selection.builtin_modules.clone(),
            mount_timeout_secs: opts.config.mount_timeout_secs,
            debug: opts.config.debug,
            network: init_network,
            ssh: init_ssh,
            verity: opts.config.verity.clone(),
            ab: opts.config.ab.clone(),
        };
        let init_cfg_json = serde_json::to_vec_pretty(&init_cfg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        writer.add_file("etc/rooster.init.json", 0o644, &init_cfg_json)?;
        entry_count += 1;

        writer.add_file(
            "usr/lib/modules/modules.dep",
            0o644,
            selection.modules_dep.as_bytes(),
        )?;
        writer.add_file(
            "usr/lib/modules/modules.alias",
            0o644,
            selection.modules_alias.as_bytes(),
        )?;
        writer.add_file(
            "usr/lib/modules/modules.softdep",
            0o644,
            selection.modules_softdep.as_bytes(),
        )?;
        entry_count += 3;

        for m in &selection.modules {
            let src = modules_dir.join(&m.src_rel_path);
            let data = read_decompressed_module(&src)?;
            let dst = format!("usr/lib/modules/{}", m.dst_rel_path);
            ensure_cpio_parent_dirs(&mut writer, &mut created_dirs, &dst)?;
            writer.add_file(&dst, 0o644, &data)?;
            entry_count += 1;
        }

        for extra in &opts.config.extra_files {
            let (host_path, archive_path) = if let Some((src, dst)) = extra.split_once(':') {
                (Path::new(src), dst.trim_start_matches('/'))
            } else {
                (Path::new(extra), extra.trim_start_matches('/'))
            };
            let meta = fs::metadata(host_path)?;
            let mode = meta.permissions().mode() & 0o7777;
            let data = fs::read(host_path)?;
            ensure_cpio_parent_dirs(&mut writer, &mut created_dirs, archive_path)?;
            writer.add_file(archive_path, mode, &data)?;
            entry_count += 1;
        }

        let (_, total) = writer.finish()?;
        total
    };

    if let Some(parent) = opts.output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let out_file = File::create(&opts.output)?;
    match opts.config.compression {
        Compression::None => {
            let mut w = io::BufWriter::new(out_file);
            w.write_all(&raw_cpio)?;
            w.flush()?;
        }
        Compression::Gzip => {
            let mut enc = GzEncoder::new(out_file, flate2::Compression::default());
            enc.write_all(&raw_cpio)?;
            enc.finish()?;
        }
        Compression::Zstd => {
            let mut enc = zstd::stream::Encoder::new(out_file, 3)?;
            enc.write_all(&raw_cpio)?;
            enc.finish()?;
        }
    }

    let output_bytes = fs::metadata(&opts.output)?.len();

    Ok(BuildStats {
        output: opts.output.clone(),
        compression: opts.config.compression,
        module_count: selection.modules.len(),
        entry_count,
        cpio_bytes,
        output_bytes,
    })
}

pub fn inspect_image(path: &Path) -> io::Result<InspectReport> {
    let raw = fs::read(path)?;
    let file_bytes = raw.len() as u64;

    let (compression, cpio_data) = if raw.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        let dec = zstd::stream::decode_all(raw.as_slice())?;
        (Compression::Zstd, dec)
    } else if raw.starts_with(&[0x1F, 0x8B]) {
        let mut dec = GzDecoder::new(raw.as_slice());
        let mut out = Vec::new();
        dec.read_to_end(&mut out)?;
        (Compression::Gzip, out)
    } else if raw.starts_with(b"070701") {
        (Compression::None, raw)
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unrecognized initramfs format (expected zstd, gzip, or newc cpio)",
        ));
    };

    let cpio_bytes = cpio_data.len();
    let entries = read_cpio_entries(cpio_data.as_slice())?;
    let init_config = entries
        .iter()
        .find(|e| e.name == "etc/rooster.init.json")
        .and_then(|e| serde_json::from_slice::<InitConfig>(&e.data).ok());
    let init_features = entries
        .iter()
        .find(|e| e.name == "init")
        .and_then(|e| parse_init_features_from_binary(&e.data));

    Ok(InspectReport {
        compression,
        file_bytes,
        cpio_bytes,
        entries,
        init_config,
        init_features,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;

    fn make_temp_dir(label: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("rooster_gen_test_{}_{}", std::process::id(), label));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn build_and_inspect_all_compressions() {
        let dir = make_temp_dir("build");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(mod_dir.join("kernel/drivers/nvme/host")).unwrap();
        fs::create_dir_all(mod_dir.join("kernel/fs/ext4")).unwrap();
        fs::create_dir_all(mod_dir.join("kernel/fs/jbd2")).unwrap();

        // Write uncompressed .ko, gzipped .ko.gz, and zstd .ko.zst
        fs::write(mod_dir.join("kernel/fs/jbd2/jbd2.ko"), b"ELF_JBD2").unwrap();

        let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(b"ELF_EXT4").unwrap();
        fs::write(
            mod_dir.join("kernel/fs/ext4/ext4.ko.gz"),
            gz.finish().unwrap(),
        )
        .unwrap();

        let zst_bytes = zstd::stream::encode_all(&b"ELF_NVME"[..], 1).unwrap();
        fs::write(
            mod_dir.join("kernel/drivers/nvme/host/nvme.ko.zst"),
            zst_bytes,
        )
        .unwrap();

        fs::write(
            mod_dir.join("modules.dep"),
            "\
kernel/fs/ext4/ext4.ko.gz: kernel/fs/jbd2/jbd2.ko
kernel/fs/jbd2/jbd2.ko:
kernel/drivers/nvme/host/nvme.ko.zst:
",
        )
        .unwrap();
        fs::write(mod_dir.join("modules.alias"), "alias pci:v00001234* nvme\n").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"MOCK_INIT_BINARY").unwrap();

        let extra_src = dir.join("hello.txt");
        fs::write(&extra_src, b"hello extra").unwrap();

        for comp in [Compression::None, Compression::Gzip, Compression::Zstd] {
            let out = dir.join(format!("initrd.{comp}.img"));
            let opts = BuildOptions {
                output: out.clone(),
                init_bin: init_bin.clone(),
                kernel: None,
                modules_dir: Some(mod_dir.clone()),
                config: GeneratorConfig {
                    compression: comp,
                    universal: true,
                    init_bin: None,
                    modules: vec![],
                    modules_force_load: vec!["nvme".into()],
                    mount_timeout_secs: 15,
                    extra_files: vec![format!("{}:etc/hello.txt", extra_src.display())],
                    debug: true,
                    network: Default::default(),
                    ssh: Default::default(),
                    verity: Default::default(),
                    ab: Default::default(),
                },
            };

            let stats = build_image(&opts).unwrap();
            assert_eq!(stats.module_count, 3);

            let report = inspect_image(&out).unwrap();
            assert_eq!(report.compression, comp);
            let cfg = report.init_config.unwrap();
            assert_eq!(cfg.mount_timeout_secs, 15);
            assert!(cfg.debug);

            let names: Vec<&str> = report.entries.iter().map(|e| e.name.as_str()).collect();
            assert!(names.contains(&"init"));
            assert!(names.contains(&"etc/hello.txt"));
            assert!(names.contains(&"usr/lib/modules/kernel/fs/ext4/ext4.ko"));
            assert!(names.contains(&"usr/lib/modules/kernel/drivers/nvme/host/nvme.ko"));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_includes_network_modules_and_ssh_keys() {
        use rooster_common::config::{NetworkConfig, SshConfig};

        let dir = make_temp_dir("net_ssh");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(mod_dir.join("kernel/drivers/net/ethernet/intel")).unwrap();
        fs::create_dir_all(mod_dir.join("kernel/net/packet")).unwrap();
        fs::create_dir_all(mod_dir.join("kernel/drivers/nvme/host")).unwrap();

        fs::write(
            mod_dir.join("kernel/drivers/net/ethernet/intel/e1000.ko"),
            b"ELF_E1000",
        )
        .unwrap();
        fs::write(
            mod_dir.join("kernel/net/packet/af_packet.ko"),
            b"ELF_AF_PACKET",
        )
        .unwrap();
        fs::write(
            mod_dir.join("kernel/drivers/nvme/host/nvme.ko"),
            b"ELF_NVME",
        )
        .unwrap();

        fs::write(
            mod_dir.join("modules.dep"),
            "\
kernel/drivers/net/ethernet/intel/e1000.ko:
kernel/net/packet/af_packet.ko:
kernel/drivers/nvme/host/nvme.ko:
",
        )
        .unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"MOCK_INIT_BINARY").unwrap();

        let auth_keys = dir.join("authorized_keys");
        fs::write(
            &auth_keys,
            b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host\n",
        )
        .unwrap();

        let host_key = dir.join("ssh_host_ed25519_key");
        fs::write(
            &host_key,
            b"-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .unwrap();

        // First without network enabled: network modules should NOT be included under universal.
        let out_no_net = dir.join("no_net.img");
        build_image(&BuildOptions {
            output: out_no_net.clone(),
            init_bin: init_bin.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            config: GeneratorConfig {
                compression: Compression::None,
                universal: true,
                ..GeneratorConfig::default()
            },
        })
        .unwrap();
        let report_no_net = inspect_image(&out_no_net).unwrap();
        let names_no_net: Vec<&str> = report_no_net
            .entries
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        assert!(
            !names_no_net.contains(&"usr/lib/modules/kernel/drivers/net/ethernet/intel/e1000.ko")
        );
        assert!(!names_no_net.contains(&"usr/lib/modules/kernel/net/packet/af_packet.ko"));

        // With SSH enabled: network modules and SSH keys should be bundled.
        let out_ssh = dir.join("with_ssh.img");
        build_image(&BuildOptions {
            output: out_ssh.clone(),
            init_bin,
            kernel: None,
            modules_dir: Some(mod_dir),
            config: GeneratorConfig {
                compression: Compression::None,
                universal: true,
                network: NetworkConfig {
                    enable: false,
                    ..NetworkConfig::default()
                },
                ssh: SshConfig {
                    enable: true,
                    port: 2222,
                    authorized_keys: Some(auth_keys.to_string_lossy().into_owned()),
                    host_key: Some(host_key.to_string_lossy().into_owned()),
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();
        let report_ssh = inspect_image(&out_ssh).unwrap();
        let cfg = report_ssh.init_config.unwrap();
        assert!(cfg.network.enable);
        assert!(cfg.ssh.enable);
        assert_eq!(cfg.ssh.port, 2222);
        assert_eq!(
            cfg.ssh.authorized_keys.as_deref(),
            Some("/etc/rooster/authorized_keys")
        );
        assert_eq!(
            cfg.ssh.host_key.as_deref(),
            Some("/etc/rooster/ssh_host_key")
        );

        let names_ssh: Vec<&str> = report_ssh.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names_ssh.contains(&"usr/lib/modules/kernel/drivers/net/ethernet/intel/e1000.ko"));
        assert!(names_ssh.contains(&"usr/lib/modules/kernel/net/packet/af_packet.ko"));
        assert!(names_ssh.contains(&"etc/rooster/authorized_keys"));
        assert!(names_ssh.contains(&"etc/rooster/ssh_host_key"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_includes_verity_modules_and_ab_config() {
        use rooster_common::config::{AbConfig, VerityConfig};

        let dir = make_temp_dir("verity_ab");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(mod_dir.join("kernel/drivers/md")).unwrap();
        fs::create_dir_all(mod_dir.join("kernel/crypto")).unwrap();

        fs::write(mod_dir.join("kernel/drivers/md/dm-mod.ko"), b"ELF_DM_MOD").unwrap();
        fs::write(
            mod_dir.join("kernel/drivers/md/dm-bufio.ko"),
            b"ELF_DM_BUFIO",
        )
        .unwrap();
        fs::write(
            mod_dir.join("kernel/drivers/md/dm-verity.ko"),
            b"ELF_DM_VERITY",
        )
        .unwrap();
        fs::write(
            mod_dir.join("kernel/crypto/sha256_generic.ko"),
            b"ELF_SHA256",
        )
        .unwrap();

        fs::write(
            mod_dir.join("modules.dep"),
            "\
kernel/drivers/md/dm-mod.ko:
kernel/drivers/md/dm-bufio.ko:
kernel/drivers/md/dm-verity.ko: kernel/drivers/md/dm-mod.ko kernel/drivers/md/dm-bufio.ko
kernel/crypto/sha256_generic.ko:
",
        )
        .unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"MOCK_INIT_BINARY").unwrap();

        let out = dir.join("verity_ab.img");
        build_image(&BuildOptions {
            output: out.clone(),
            init_bin,
            kernel: None,
            modules_dir: Some(mod_dir),
            config: GeneratorConfig {
                compression: Compression::None,
                universal: false,
                verity: VerityConfig {
                    enable: true,
                    name: "verity_root".to_string(),
                    ..VerityConfig::default()
                },
                ab: AbConfig {
                    enable: true,
                    default_slot: "b".to_string(),
                    ..AbConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();

        let report = inspect_image(&out).unwrap();
        let cfg = report.init_config.unwrap();
        assert!(cfg.verity.enable);
        assert_eq!(cfg.verity.name, "verity_root");
        assert!(cfg.ab.enable);
        assert_eq!(cfg.ab.default_slot, "b");

        let names: Vec<&str> = report.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"usr/lib/modules/kernel/drivers/md/dm-verity.ko"));
        assert!(names.contains(&"usr/lib/modules/kernel/drivers/md/dm-mod.ko"));
        assert!(names.contains(&"usr/lib/modules/kernel/drivers/md/dm-bufio.ko"));
        assert!(names.contains(&"usr/lib/modules/kernel/crypto/sha256_generic.ko"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_validates_embedded_init_features() {
        use rooster_common::config::{
            AbConfig, AbSlotConfig, NetworkConfig, SshConfig, VerityConfig,
        };

        let dir = make_temp_dir("feature_validation");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(&mod_dir).unwrap();
        fs::write(mod_dir.join("modules.dep"), "").unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        let minimal_init = dir.join("rooster-init-minimal");
        fs::write(&minimal_init, b"ELF\0ROOSTER_INIT_FEATURES:;\0").unwrap();

        let basic_out = dir.join("basic.img");
        build_image(&BuildOptions {
            output: basic_out.clone(),
            init_bin: minimal_init.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            config: GeneratorConfig {
                compression: Compression::None,
                ..GeneratorConfig::default()
            },
        })
        .unwrap();
        let basic_report = inspect_image(&basic_out).unwrap();
        assert_eq!(basic_report.init_features, Some(Vec::new()));

        let err_net = build_image(&BuildOptions {
            output: dir.join("fail_net.img"),
            init_bin: minimal_init.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            config: GeneratorConfig {
                compression: Compression::None,
                network: NetworkConfig {
                    enable: true,
                    ..NetworkConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap_err();
        assert_eq!(err_net.kind(), io::ErrorKind::InvalidInput);
        assert!(err_net.to_string().contains("net"));

        let auth_keys = dir.join("authorized_keys");
        fs::write(&auth_keys, b"ssh-ed25519 AAAATest test@host\n").unwrap();
        let err_ssh = build_image(&BuildOptions {
            output: dir.join("fail_ssh.img"),
            init_bin: minimal_init.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            config: GeneratorConfig {
                compression: Compression::None,
                ssh: SshConfig {
                    enable: true,
                    authorized_keys: Some(auth_keys.to_string_lossy().into_owned()),
                    ..SshConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap_err();
        assert_eq!(err_ssh.kind(), io::ErrorKind::InvalidInput);
        assert!(err_ssh.to_string().contains("ssh"));

        let err_verity = build_image(&BuildOptions {
            output: dir.join("fail_verity.img"),
            init_bin: minimal_init.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            config: GeneratorConfig {
                compression: Compression::None,
                verity: VerityConfig {
                    enable: true,
                    ..VerityConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap_err();
        assert_eq!(err_verity.kind(), io::ErrorKind::InvalidInput);
        assert!(err_verity.to_string().contains("verity"));

        let err_ab = build_image(&BuildOptions {
            output: dir.join("fail_ab.img"),
            init_bin: minimal_init,
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            config: GeneratorConfig {
                compression: Compression::None,
                ab: AbConfig {
                    enable: true,
                    ..AbConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap_err();
        assert_eq!(err_ab.kind(), io::ErrorKind::InvalidInput);
        assert!(err_ab.to_string().contains("ab"));

        let ab_only_init = dir.join("rooster-init-ab");
        fs::write(&ab_only_init, b"ELF\0ROOSTER_INIT_FEATURES:ab;\0").unwrap();
        let err_ab_verity = build_image(&BuildOptions {
            output: dir.join("fail_ab_verity.img"),
            init_bin: ab_only_init,
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            config: GeneratorConfig {
                compression: Compression::None,
                ab: AbConfig {
                    enable: true,
                    slot_a: AbSlotConfig {
                        root_hash: Some("deadbeef".to_string()),
                        ..AbSlotConfig::default()
                    },
                    ..AbConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap_err();
        assert_eq!(err_ab_verity.kind(), io::ErrorKind::InvalidInput);
        assert!(err_ab_verity.to_string().contains("verity"));

        let full_init = dir.join("rooster-init-full");
        fs::write(
            &full_init,
            b"ELF\0ROOSTER_INIT_FEATURES:ab,luks2,net,ssh,verity;\0",
        )
        .unwrap();
        let full_out = dir.join("full.img");
        build_image(&BuildOptions {
            output: full_out.clone(),
            init_bin: full_init,
            kernel: None,
            modules_dir: Some(mod_dir),
            config: GeneratorConfig {
                compression: Compression::None,
                ssh: SshConfig {
                    enable: true,
                    authorized_keys: Some(auth_keys.to_string_lossy().into_owned()),
                    ..SshConfig::default()
                },
                verity: VerityConfig {
                    enable: true,
                    ..VerityConfig::default()
                },
                ab: AbConfig {
                    enable: true,
                    ..AbConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();
        let full_report = inspect_image(&full_out).unwrap();
        assert_eq!(
            full_report.init_features,
            Some(vec![
                "ab".to_string(),
                "luks2".to_string(),
                "net".to_string(),
                "ssh".to_string(),
                "verity".to_string(),
            ])
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
