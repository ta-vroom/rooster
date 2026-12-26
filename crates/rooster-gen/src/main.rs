mod builder;
mod firmware;
mod host;
mod modules;

use crate::builder::{
    BuildOptions, ExtractOptions, build_images, extract_image, inspect_image, read_image_file,
};
use clap::{Parser, Subcommand};
use rooster_common::config::{Compression, EmergencyShellConfig, GeneratorConfig};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "rooster",
    version,
    about = "Fast udev-less initramfs generator"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Build a compressed initramfs image
    Build {
        /// Output image path
        #[arg(short, long)]
        output: PathBuf,
        #[command(flatten)]
        layers: builder::Layers,
        /// Target kernel version (defaults to running kernel)
        #[arg(long)]
        kernel: Option<String>,
        /// Override kernel modules directory (defaults to /usr/lib/modules/<kernel>)
        #[arg(long)]
        modules_dir: Option<PathBuf>,
        /// Path to rooster-init binary (defaults to sibling 'rooster-init' or /usr/lib/rooster/rooster-init)
        #[arg(long)]
        init_bin: Option<PathBuf>,
        /// Optional TOML config file
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Compression algorithm (none, gzip, zstd)
        #[arg(long)]
        compression: Option<Compression>,
        /// Compression level (1-19 for zstd, 0-9 for gzip)
        #[arg(long)]
        compression_level: Option<u32>,
        /// Include all boot-relevant storage/fs/input drivers rather than host-only
        #[arg(long)]
        universal: bool,
        /// Add module (prefix with '-' to exclude); repeatable
        #[arg(long = "add-module")]
        add_modules: Vec<String>,
        /// Force-load module early during init; repeatable
        #[arg(long = "force-load")]
        force_load: Vec<String>,
        /// Include extra file (<path> or <host_path>:<archive_path>); repeatable
        #[arg(long = "extra-file")]
        extra_files: Vec<String>,
        /// Enable debug logging inside rooster-init
        #[arg(long)]
        debug: bool,
        /// Include network drivers and enable early network bring-up
        #[arg(long)]
        enable_network: bool,
        /// SSH authorized_keys source (host path, initramfs:<path>, or <dev>:<path> e.g. gpt-auto:esp:/unlock/authorized_keys); repeatable
        #[arg(long)]
        ssh_authorized_keys: Vec<String>,
        /// Optional path to OpenSSH private host key file for initramfs SSH server
        #[arg(long)]
        ssh_host_key: Option<PathBuf>,
        /// SSH server port for remote LUKS2/ZFS unlock (default 22)
        #[arg(long)]
        ssh_port: Option<u16>,
        /// Include dm-verity kernel modules and enable verified rootfs support
        #[arg(long)]
        enable_verity: bool,
        /// Path or spec (base64:<b64>, key:<desc>, or file path) for dm-verity PKCS#7 root hash signature
        #[arg(long)]
        verity_root_hash_sig: Option<String>,
        /// Override host firmware directory (defaults to /lib/firmware, /usr/lib/firmware)
        #[arg(long)]
        firmware_dir: Option<PathBuf>,
        /// Include extra firmware path or glob (prefix with '-' to exclude); repeatable
        #[arg(long = "add-firmware")]
        add_firmware: Vec<String>,
        /// Automatically bundle firmware referenced in module .modinfo
        #[arg(long)]
        bundle_firmware: bool,
        /// Disable automatic firmware bundling from module .modinfo
        #[arg(long)]
        no_firmware: bool,
        /// Include LVM2 device-mapper modules and enable LVM2 volume assembly
        #[arg(long)]
        enable_lvm: bool,
        /// Include software RAID (md) modules and enable mdraid assembly
        #[arg(long)]
        enable_mdraid: bool,
        /// Enable Clevis (Tang/NBDE) automatic LUKS unlock (enables early network)
        #[arg(long)]
        enable_clevis: bool,
        /// Bundle busybox and drop into an emergency recovery shell on boot failure
        #[arg(long)]
        enable_emergency_shell: bool,
        /// Path to busybox binary for the emergency shell (implies --enable-emergency-shell)
        #[arg(long)]
        busybox: Option<PathBuf>,
        /// Extra mount after mounting root (<source>:<target>[:<fstype>[:<options>]]); repeatable
        #[arg(long = "mount")]
        mounts: Vec<String>,
        /// Pre-switch_root hook (<host_path>, <host_path>:<archive_path>, initramfs:<path>, or builtin:<name>); repeatable
        #[arg(long = "pre-switch-root-hook")]
        pre_switch_root_hooks: Vec<String>,
        /// Override a named pre-switch_root hook in place (<name>=<hook_spec>); repeatable
        #[arg(long = "override-hook", value_name = "NAME=SPEC")]
        override_hooks: Vec<String>,
        /// Disable a named pre-switch_root hook (<name>); repeatable
        #[arg(long = "disable-hook", value_name = "NAME")]
        disable_hooks: Vec<String>,
    },
    /// Inspect an existing initramfs image
    Inspect {
        /// Path to initramfs image
        image: PathBuf,
        /// Print every entry inside the archive
        #[arg(long)]
        list: bool,
    },
    /// Print the contents of a file inside an initramfs image to stdout
    Cat {
        /// Path to initramfs image
        image: PathBuf,
        /// File path inside the archive (e.g. etc/rooster.init.json)
        path: String,
    },
    /// Unpack an initramfs image into a directory
    Extract {
        /// Path to initramfs image
        image: PathBuf,
        /// Destination directory to extract into
        #[arg(short = 'o', long, visible_short_alias = 'C', default_value = ".")]
        output: PathBuf,
        /// Specific file or directory path(s) inside the archive to extract (extracts all if omitted)
        paths: Vec<String>,
        /// Overwrite existing files in the destination directory
        #[arg(long)]
        force: bool,
        /// Print each extracted entry path
        #[arg(short, long)]
        verbose: bool,
    },
}

fn resolve_init_bin(explicit: Option<PathBuf>, config_init_bin: Option<&str>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    if let Some(p) = config_init_bin {
        return PathBuf::from(p);
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join("rooster-init");
        if sibling.exists() {
            return sibling;
        }
    }
    let system_bin = Path::new("/usr/lib/rooster/rooster-init");
    if system_bin.exists() {
        return system_bin.to_path_buf();
    }
    PathBuf::from("rooster-init")
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Build {
            output,
            layers,
            kernel,
            modules_dir,
            init_bin,
            config,
            compression,
            compression_level,
            universal,
            add_modules,
            force_load,
            extra_files,
            debug,
            enable_network,
            ssh_authorized_keys,
            ssh_host_key,
            ssh_port,
            enable_verity,
            verity_root_hash_sig,
            firmware_dir,
            add_firmware,
            bundle_firmware,
            no_firmware,
            enable_lvm,
            enable_mdraid,
            enable_clevis,
            enable_emergency_shell,
            busybox,
            mounts,
            pre_switch_root_hooks,
            override_hooks,
            disable_hooks,
        } => {
            let mut gen_cfg = if let Some(cfg_path) = config {
                let raw = match fs::read_to_string(&cfg_path) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read config {}: {e}", cfg_path.display());
                        std::process::exit(1);
                    }
                };
                match toml::from_str::<GeneratorConfig>(&raw) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("error: invalid TOML in {}: {e}", cfg_path.display());
                        std::process::exit(1);
                    }
                }
            } else {
                GeneratorConfig::default()
            };

            if let Some(comp) = compression {
                gen_cfg.compression = comp;
            }
            if let Some(level) = compression_level {
                gen_cfg.compression_level = Some(level);
            }
            if universal {
                gen_cfg.universal = true;
            }
            if debug {
                gen_cfg.debug = true;
            }
            if enable_network {
                gen_cfg.network.enable = true;
            }
            if !ssh_authorized_keys.is_empty() {
                gen_cfg.ssh.enable = true;
                gen_cfg.network.enable = true;
                for spec in ssh_authorized_keys {
                    if gen_cfg.ssh.authorized_keys.is_none() {
                        gen_cfg.ssh.authorized_keys = Some(spec);
                    } else {
                        gen_cfg.ssh.authorized_keys_files.push(spec);
                    }
                }
            }
            if let Some(host_key_path) = ssh_host_key {
                gen_cfg.ssh.host_key = Some(host_key_path.to_string_lossy().into_owned());
            }
            if let Some(port) = ssh_port {
                gen_cfg.ssh.port = port;
            }
            if enable_verity {
                gen_cfg.verity.enable = true;
            }
            if let Some(sig_spec) = verity_root_hash_sig {
                gen_cfg.verity.enable = true;
                gen_cfg.verity.root_hash_sig = Some(sig_spec);
            }
            if bundle_firmware {
                gen_cfg.bundle_firmware = true;
            }
            if no_firmware {
                gen_cfg.bundle_firmware = false;
            }
            if enable_lvm {
                gen_cfg.features.lvm = true;
            }
            if enable_mdraid {
                gen_cfg.features.mdraid = true;
            }
            if enable_clevis {
                gen_cfg.features.clevis = true;
                gen_cfg.network.enable = true;
            }
            if enable_emergency_shell {
                gen_cfg
                    .emergency_shell
                    .get_or_insert_with(EmergencyShellConfig::default)
                    .enable = true;
            }
            if let Some(bb_path) = busybox {
                let es = gen_cfg
                    .emergency_shell
                    .get_or_insert_with(EmergencyShellConfig::default);
                es.enable = true;
                es.busybox = Some(bb_path.to_string_lossy().into_owned());
            }
            gen_cfg.modules.extend(add_modules);
            gen_cfg.modules_force_load.extend(force_load);
            gen_cfg.extra_files.extend(extra_files);
            gen_cfg.firmware.extend(add_firmware);
            for spec in mounts {
                match rooster_common::cmdline::parse_mount_spec(&spec) {
                    Some(m) => gen_cfg.mounts.push(m),
                    None => {
                        eprintln!(
                            "error: invalid --mount spec '{spec}' (expected <source>:<target>[:<fstype>[:<options>]])"
                        );
                        std::process::exit(1);
                    }
                }
            }
            gen_cfg.pre_switch_root_hooks.extend(
                pre_switch_root_hooks
                    .into_iter()
                    .map(rooster_common::config::PreSwitchRootHookSpec::Shorthand),
            );
            gen_cfg.override_hooks.extend(override_hooks);
            gen_cfg.disable_hooks.extend(disable_hooks);

            let resolved_init_bin = resolve_init_bin(init_bin, gen_cfg.init_bin.as_deref());
            let opts = BuildOptions {
                output,
                init_bin: resolved_init_bin,
                kernel,
                modules_dir,
                firmware_dir,
                config: gen_cfg,
            };

            match build_images(&opts, &layers) {
                Ok(images) => {
                    for stats in images {
                        println!(
                            "built {} (compression={}, modules={}, firmware={}, entries={}, cpio={} B, output={} B)",
                            stats.output.display(),
                            stats.compression,
                            stats.module_count,
                            stats.firmware_count,
                            stats.entry_count,
                            stats.cpio_bytes,
                            stats.output_bytes
                        );
                    }
                }
                Err(e) => {
                    eprintln!("error: build failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Commands::Inspect { image, list } => match inspect_image(&image) {
            Ok(report) => {
                let mod_count = report
                    .entries
                    .iter()
                    .filter(|e| e.name.ends_with(".ko"))
                    .count();
                let fw_count = report
                    .entries
                    .iter()
                    .filter(|e| e.name.starts_with("lib/firmware/") && !e.is_dir())
                    .count();
                println!(
                    "{}: compression={}, file={} B, cpio={} B, entries={}, modules={}, firmware={}",
                    image.display(),
                    report.compression,
                    report.file_bytes,
                    report.cpio_bytes,
                    report.entries.len(),
                    mod_count,
                    fw_count
                );
                if let Some(feats) = report.init_features {
                    let display = if feats.is_empty() {
                        "none".to_string()
                    } else {
                        feats.join(", ")
                    };
                    println!("init features: {display}");
                }
                if let Some(cfg) = report.init_config {
                    let builtin_count = report
                        .entries
                        .iter()
                        .find(|e| e.name == "usr/lib/modules/modules.builtin")
                        .map_or(cfg.builtin_modules.len(), |e| {
                            String::from_utf8_lossy(&e.data)
                                .lines()
                                .filter(|l| !l.trim().is_empty())
                                .count()
                        });
                    println!(
                        "init config: timeout={}s, debug={}, force_load={:?}, builtins={}",
                        cfg.mount_timeout_secs, cfg.debug, cfg.modules_force_load, builtin_count
                    );
                    if cfg.network.enable || cfg.ssh.enable {
                        println!(
                            "network/ssh: net_enable={}, dhcp={}, ssh_enable={}, ssh_port={}, auth_keys={:?}",
                            cfg.network.enable,
                            cfg.network.dhcp,
                            cfg.ssh.enable,
                            cfg.ssh.port,
                            cfg.ssh.authorized_keys
                        );
                    }
                    if cfg.verity.enable {
                        if let Some(ref sig) = cfg.verity.root_hash_sig {
                            println!(
                                "verity: enable={}, name={}, root_hash_sig={:?}",
                                cfg.verity.enable, cfg.verity.name, sig
                            );
                        } else {
                            println!(
                                "verity: enable={}, name={}",
                                cfg.verity.enable, cfg.verity.name
                            );
                        }
                    }
                    if cfg.features.lvm || cfg.features.mdraid {
                        println!(
                            "storage: lvm={}, mdraid={}",
                            cfg.features.lvm, cfg.features.mdraid
                        );
                    }
                    if cfg.features.clevis {
                        println!("clevis: enable=true");
                    }
                    if let Some(es) = cfg.emergency_shell.as_ref().filter(|e| e.enable) {
                        println!("emergency shell: enable=true, busybox={:?}", es.busybox);
                    }
                    if !cfg.mounts.is_empty() {
                        println!("mounts: {}", cfg.mounts.len());
                    }
                    if !cfg.pre_switch_root_hooks.is_empty() {
                        println!("pre_switch_root_hooks: {:?}", cfg.pre_switch_root_hooks);
                    }
                }
                if list {
                    for entry in &report.entries {
                        let kind = if entry.is_dir() {
                            'd'
                        } else if entry.is_symlink() {
                            'l'
                        } else {
                            '-'
                        };
                        println!(
                            "{kind}{:04o} {:>10} {}",
                            entry.mode & 0o7777,
                            entry.data.len(),
                            entry.name
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("error: inspect failed: {e}");
                std::process::exit(1);
            }
        },
        Commands::Cat { image, path } => match read_image_file(&image, &path) {
            Ok(data) => {
                let mut stdout = io::stdout().lock();
                if let Err(e) = stdout.write_all(&data).and_then(|()| stdout.flush())
                    && e.kind() != io::ErrorKind::BrokenPipe
                {
                    eprintln!("error: failed to write output: {e}");
                    std::process::exit(1);
                }
            }
            Err(e) => {
                eprintln!("error: cat failed: {e}");
                std::process::exit(1);
            }
        },
        Commands::Extract {
            image,
            output,
            paths,
            force,
            verbose,
        } => {
            let opts = ExtractOptions {
                dest: output.clone(),
                paths,
                force,
                verbose,
            };
            match extract_image(&image, &opts) {
                Ok(stats) => {
                    if stats.skipped > 0 {
                        println!(
                            "extracted {} entries to {} (files={}, dirs={}, symlinks={}, skipped={})",
                            stats.entries,
                            output.display(),
                            stats.files,
                            stats.dirs,
                            stats.symlinks,
                            stats.skipped
                        );
                    } else {
                        println!(
                            "extracted {} entries to {} (files={}, dirs={}, symlinks={})",
                            stats.entries,
                            output.display(),
                            stats.files,
                            stats.dirs,
                            stats.symlinks
                        );
                    }
                }
                Err(e) => {
                    eprintln!("error: extract failed: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}
