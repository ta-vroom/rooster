mod builder;
mod host;
mod modules;

use crate::builder::{build_image, inspect_image, BuildOptions};
use clap::{Parser, Subcommand};
use rooster_common::config::{Compression, GeneratorConfig};
use std::fs;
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
        /// Path to OpenSSH authorized_keys file for remote LUKS unlock (enables SSH & network)
        #[arg(long)]
        ssh_authorized_keys: Option<PathBuf>,
        /// Optional path to OpenSSH private host key file for initramfs SSH server
        #[arg(long)]
        ssh_host_key: Option<PathBuf>,
        /// SSH server port for remote LUKS unlock (default 22)
        #[arg(long)]
        ssh_port: Option<u16>,
    },
    /// Inspect an existing initramfs image
    Inspect {
        /// Path to initramfs image
        image: PathBuf,
        /// Print every entry inside the archive
        #[arg(long)]
        list: bool,
    },
}

fn resolve_init_bin(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let sibling = parent.join("rooster-init");
            if sibling.exists() {
                return sibling;
            }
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
            gen_cfg.modules.extend(add_modules);
            gen_cfg.modules_force_load.extend(force_load);
            gen_cfg.extra_files.extend(extra_files);

            let opts = BuildOptions {
                output,
                init_bin: resolve_init_bin(init_bin),
                kernel,
                modules_dir,
                config: gen_cfg,
            };

            match build_image(&opts) {
                Ok(stats) => {
                    println!(
                        "built {} (compression={}, modules={}, entries={}, cpio={} B, output={} B)",
                        stats.output.display(),
                        stats.compression,
                        stats.module_count,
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
                println!(
                    "{}: compression={}, file={} B, cpio={} B, entries={}, modules={}",
                    image.display(),
                    report.compression,
                    report.file_bytes,
                    report.cpio_bytes,
                    report.entries.len(),
                    mod_count
                );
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
    }
}
