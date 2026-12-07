mod builder;
mod firmware;
mod host;
mod modules;

use crate::builder::{
    BuildOptions, ExtractOptions, build_image, extract_image, inspect_image, read_image_file,
};
use clap::{Parser, Subcommand};
use rooster_common::ab::{AB_STATE_SIZE, AbState, Slot, SlotMeta};
use rooster_common::config::{Compression, GeneratorConfig};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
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
        /// Path to OpenSSH authorized_keys file for remote LUKS2/ZFS unlock (enables SSH & network)
        #[arg(long)]
        ssh_authorized_keys: Option<PathBuf>,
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
        /// Enable A/B slot selection support (also seeds dm-verity modules)
        #[arg(long)]
        enable_ab: bool,
        /// Override host firmware directory (defaults to /lib/firmware, /usr/lib/firmware)
        #[arg(long)]
        firmware_dir: Option<PathBuf>,
        /// Include extra firmware path or glob (prefix with '-' to exclude); repeatable
        #[arg(long = "add-firmware")]
        add_firmware: Vec<String>,
        /// Disable automatic firmware bundling from module .modinfo
        #[arg(long)]
        no_firmware: bool,
        /// Include LVM2 device-mapper modules and enable LVM2 volume assembly
        #[arg(long)]
        enable_lvm: bool,
        /// Include software RAID (md) modules and enable mdraid assembly
        #[arg(long)]
        enable_mdraid: bool,
        /// Include ZFS modules, zpool binary, and enable ZFS root import/mount
        #[arg(long)]
        enable_zfs: bool,
        /// Path to ZFS pool cachefile to bundle (defaults to /etc/zfs/zpool.cache if present)
        #[arg(long)]
        zfs_cachefile: Option<PathBuf>,
        /// Enable Clevis (Tang/NBDE) automatic LUKS unlock (enables early network)
        #[arg(long)]
        enable_clevis: bool,
        /// Bundle busybox and drop into an emergency recovery shell on boot failure
        #[arg(long)]
        enable_emergency_shell: bool,
        /// Path to busybox binary for the emergency shell (implies --enable-emergency-shell)
        #[arg(long)]
        busybox: Option<PathBuf>,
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
    /// Manage A/B boot-control state partition or image
    Ab {
        #[command(subcommand)]
        action: AbCommands,
    },
}

#[derive(Subcommand)]
enum AbCommands {
    /// Initialize a 512-byte A/B boot-control state block
    Init {
        /// Output file or block device path
        path: PathBuf,
        /// Initial active slot (a or b)
        #[arg(long, default_value = "a")]
        active: String,
        /// Priority for slot A (0 = unbootable)
        #[arg(long, default_value_t = 15)]
        priority_a: u8,
        /// Priority for slot B (0 = unbootable)
        #[arg(long, default_value_t = 14)]
        priority_b: u8,
        /// Remaining boot tries for slot A
        #[arg(long, default_value_t = 0)]
        tries_a: u8,
        /// Remaining boot tries for slot B
        #[arg(long, default_value_t = 0)]
        tries_b: u8,
        /// Mark slot A as already successful
        #[arg(long)]
        successful_a: bool,
        /// Mark slot B as already successful
        #[arg(long)]
        successful_b: bool,
    },
    /// Inspect an A/B boot-control state partition or file
    Inspect {
        /// Path to A/B state file or block device
        path: PathBuf,
    },
    /// Mark an A/B slot as successful and active
    MarkGood {
        /// Path to A/B state file or block device
        path: PathBuf,
        /// Slot to mark successful (a or b)
        #[arg(long)]
        slot: String,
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
            kernel,
            modules_dir,
            init_bin,
            config,
            compression,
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
            enable_ab,
            firmware_dir,
            add_firmware,
            no_firmware,
            enable_lvm,
            enable_mdraid,
            enable_zfs,
            zfs_cachefile,
            enable_clevis,
            enable_emergency_shell,
            busybox,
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
            if universal {
                gen_cfg.universal = true;
            }
            if debug {
                gen_cfg.debug = true;
            }
            if enable_network {
                gen_cfg.network.enable = true;
            }
            if let Some(keys_path) = ssh_authorized_keys {
                gen_cfg.ssh.enable = true;
                gen_cfg.network.enable = true;
                gen_cfg.ssh.authorized_keys = Some(keys_path.to_string_lossy().into_owned());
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
            if enable_ab {
                gen_cfg.ab.enable = true;
            }
            if no_firmware {
                gen_cfg.bundle_firmware = false;
            }
            if enable_lvm {
                gen_cfg.lvm.enable = true;
            }
            if enable_mdraid {
                gen_cfg.mdraid.enable = true;
            }
            if enable_zfs {
                gen_cfg.zfs.enable = true;
            }
            if let Some(cachefile_path) = zfs_cachefile {
                gen_cfg.zfs.enable = true;
                gen_cfg.zfs.cachefile = Some(cachefile_path.to_string_lossy().into_owned());
            }
            if enable_clevis {
                gen_cfg.clevis.enable = true;
                gen_cfg.network.enable = true;
            }
            if enable_emergency_shell {
                gen_cfg.emergency_shell.enable = true;
            }
            if let Some(bb_path) = busybox {
                gen_cfg.emergency_shell.enable = true;
                gen_cfg.emergency_shell.busybox = Some(bb_path.to_string_lossy().into_owned());
            }
            gen_cfg.modules.extend(add_modules);
            gen_cfg.modules_force_load.extend(force_load);
            gen_cfg.extra_files.extend(extra_files);
            gen_cfg.firmware.extend(add_firmware);

            let resolved_init_bin = resolve_init_bin(init_bin, gen_cfg.init_bin.as_deref());
            let opts = BuildOptions {
                output,
                init_bin: resolved_init_bin,
                kernel,
                modules_dir,
                firmware_dir,
                zfs_tools_dir: None,
                config: gen_cfg,
            };

            match build_image(&opts) {
                Ok(stats) => {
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
                    println!(
                        "init config: timeout={}s, debug={}, force_load={:?}, builtins={}",
                        cfg.mount_timeout_secs,
                        cfg.debug,
                        cfg.modules_force_load,
                        cfg.builtin_modules.len()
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
                    if cfg.verity.enable || cfg.ab.enable {
                        if let Some(ref sig) = cfg.verity.root_hash_sig {
                            println!(
                                "verity/ab: verity_enable={}, verity_name={}, root_hash_sig={:?}, ab_enable={}, default_slot={}, fallback={}",
                                cfg.verity.enable,
                                cfg.verity.name,
                                sig,
                                cfg.ab.enable,
                                cfg.ab.default_slot,
                                cfg.ab.fallback
                            );
                        } else {
                            println!(
                                "verity/ab: verity_enable={}, verity_name={}, ab_enable={}, default_slot={}, fallback={}",
                                cfg.verity.enable,
                                cfg.verity.name,
                                cfg.ab.enable,
                                cfg.ab.default_slot,
                                cfg.ab.fallback
                            );
                        }
                    }
                    if cfg.lvm.enable || cfg.mdraid.enable || cfg.zfs.enable {
                        println!(
                            "storage: lvm={}, mdraid={}, zfs={}, zfs_pool={:?}",
                            cfg.lvm.enable, cfg.mdraid.enable, cfg.zfs.enable, cfg.zfs.pool
                        );
                    }
                    if cfg.clevis.enable {
                        println!("clevis: enable=true");
                    }
                    if cfg.emergency_shell.enable {
                        println!(
                            "emergency shell: enable=true, busybox={:?}",
                            cfg.emergency_shell.busybox
                        );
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
        Commands::Ab { action } => match action {
            AbCommands::Init {
                path,
                active,
                priority_a,
                priority_b,
                tries_a,
                tries_b,
                successful_a,
                successful_b,
            } => {
                let Some(active_slot) = Slot::parse(&active) else {
                    eprintln!("error: invalid slot '{active}' (expected a or b)");
                    std::process::exit(1);
                };
                let state = AbState {
                    active_slot,
                    flags: 0,
                    slots: [
                        SlotMeta {
                            priority: priority_a,
                            tries_remaining: tries_a,
                            successful: successful_a,
                        },
                        SlotMeta {
                            priority: priority_b,
                            tries_remaining: tries_b,
                            successful: successful_b,
                        },
                    ],
                };
                let write_res = (|| -> std::io::Result<()> {
                    let mut f = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(false)
                        .open(&path)?;
                    f.seek(SeekFrom::Start(0))?;
                    f.write_all(&state.to_bytes())?;
                    f.sync_all()
                })();
                if let Err(e) = write_res {
                    eprintln!(
                        "error: failed to write A/B state to {}: {e}",
                        path.display()
                    );
                    std::process::exit(1);
                }
                println!(
                    "initialized A/B state in {} (active={})",
                    path.display(),
                    state.active_slot
                );
            }
            AbCommands::Inspect { path } => {
                let mut buf = [0u8; AB_STATE_SIZE];
                let read_res = fs::File::open(&path).and_then(|mut f| f.read_exact(&mut buf));
                let state = match read_res.and_then(|()| AbState::from_bytes(&buf)) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to inspect A/B state {}: {e}", path.display());
                        std::process::exit(1);
                    }
                };
                println!(
                    "active_slot={} flags={:#04x}",
                    state.active_slot, state.flags
                );
                for slot in [Slot::A, Slot::B] {
                    let m = state.slot_meta(slot);
                    println!(
                        "slot_{}: priority={} tries_remaining={} successful={} bootable={}",
                        slot.as_str(),
                        m.priority,
                        m.tries_remaining,
                        m.successful,
                        m.is_bootable()
                    );
                }
            }
            AbCommands::MarkGood { path, slot } => {
                let Some(target_slot) = Slot::parse(&slot) else {
                    eprintln!("error: invalid slot '{slot}' (expected a or b)");
                    std::process::exit(1);
                };
                let mut buf = [0u8; AB_STATE_SIZE];
                let mut state = match fs::File::open(&path)
                    .and_then(|mut f| f.read_exact(&mut buf))
                    .and_then(|()| AbState::from_bytes(&buf))
                {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("error: failed to read A/B state {}: {e}", path.display());
                        std::process::exit(1);
                    }
                };
                state.mark_successful(target_slot);
                let write_res = OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .and_then(|mut f| {
                        f.seek(SeekFrom::Start(0))?;
                        f.write_all(&state.to_bytes())?;
                        f.sync_all()
                    });
                if let Err(e) = write_res {
                    eprintln!("error: failed to update A/B state {}: {e}", path.display());
                    std::process::exit(1);
                }
                println!(
                    "marked slot '{}' successful and active in {}",
                    target_slot.as_str(),
                    path.display()
                );
            }
        },
    }
}
