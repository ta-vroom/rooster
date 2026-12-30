mod layers;
use crate::firmware::{default_firmware_dirs, extract_modinfo_firmware, resolve_firmware_files};
use crate::host::{detect_host_info, detect_kernel_version};
use crate::modules::{
    DecompressCtx, SelectedModule, default_modules_dir, read_decompressed_file, select_modules,
};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
pub use layers::Layers;
use layers::Output;
use rooster_common::cmdline::is_external_ssh_authorized_keys_spec;
use rooster_common::config::{
    Compression, GeneratorConfig, HookActionSpec, InitConfig, InitHook, PreSwitchRootHookSpec,
    StructuredHookSpec, expand_builtin_hook_shorthand, parse_octal_mode, parse_tmpfiles_entry,
};
use rooster_common::cpio::{CpioWriter, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, visit_cpio_entries};
use rooster_common::features::parse_init_features_from_binary;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, mpsc};

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub output: PathBuf,
    pub init_bin: PathBuf,
    pub kernel: Option<String>,
    pub modules_dir: Option<PathBuf>,
    pub firmware_dir: Option<PathBuf>,
    pub config: GeneratorConfig,
}

#[derive(Debug, Clone)]
pub struct BuildStats {
    pub output: PathBuf,
    pub compression: Compression,
    pub module_count: usize,
    pub firmware_count: usize,
    pub entry_count: usize,
    pub cpio_bytes: usize,
    pub output_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct InspectReport {
    pub compression: Compression,
    pub file_bytes: u64,
    pub cpio_bytes: usize,
    pub entry_count: usize,
    pub module_count: usize,
    pub firmware_count: usize,
    pub entries: Vec<EntryMetadata>,
    pub builtin_count: Option<usize>,
    pub init_config: Option<InitConfig>,
    pub init_features: Option<Vec<String>>,
}

#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub dest: PathBuf,
    pub paths: Vec<String>,
    pub force: bool,
    pub verbose: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractStats {
    pub entries: usize,
    pub files: usize,
    pub dirs: usize,
    pub symlinks: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone)]
pub struct EntryMetadata {
    pub name: String,
    pub mode: u32,
    pub size: usize,
}

impl EntryMetadata {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    pub fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
}

fn validate_init_features(
    init_bin: &Path,
    init_data: &[u8],
    config: &GeneratorConfig,
    network_enabled: bool,
) -> io::Result<()> {
    let mut required = Vec::new();
    if config.ssh.enable {
        required.push("ssh");
    }
    if network_enabled {
        required.push("net");
    }
    if config.verity.enable
        || config.verity.root_hash.is_some()
        || config.verity.root_hash_sig.is_some()
    {
        required.push("verity");
    }
    if config.features.lvm {
        required.push("lvm");
    }
    if config.features.mdraid {
        required.push("mdraid");
    }
    if config.features.clevis {
        required.push("clevis");
    }

    // Avoid scanning the entire ELF when there are no features to check.
    if required.is_empty() {
        return Ok(());
    }
    let Some(features) = parse_init_features_from_binary(init_data) else {
        return Ok(());
    };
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
    let Some((parent, _)) = trimmed.rsplit_once('/') else {
        return Ok(());
    };
    if created_dirs.contains(parent) {
        return Ok(());
    }
    let mut accum = String::with_capacity(parent.len());
    for part in parent.split('/') {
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

fn bundle_verity_sig<W: Write>(
    sig_spec: Option<&mut String>,
    archive_path: &str,
    writer: &mut CpioWriter<W>,
    created_dirs: &mut HashSet<String>,
    added_files: &mut HashSet<String>,
) -> io::Result<()> {
    let Some(spec_mut) = sig_spec else {
        return Ok(());
    };
    let trimmed = spec_mut.trim();
    if trimmed.is_empty() || trimmed.starts_with("base64:") || trimmed.starts_with("key:") {
        return Ok(());
    }
    let data = fs::read(trimmed).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("failed to read dm-verity root_hash_sig {trimmed}: {e}"),
        )
    })?;
    add_file_dedup(
        writer,
        created_dirs,
        added_files,
        archive_path,
        0o644,
        &data,
    )?;
    *spec_mut = format!("/{archive_path}");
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

fn add_file_dedup<W: Write>(
    writer: &mut CpioWriter<W>,
    created_dirs: &mut HashSet<String>,
    added_files: &mut HashSet<String>,
    archive_path: &str,
    mode: u32,
    data: &[u8],
) -> io::Result<bool> {
    let trimmed = archive_path.trim_start_matches('/');
    if !added_files.insert(trimmed.to_string()) {
        return Ok(false);
    }
    ensure_cpio_parent_dirs(writer, created_dirs, trimmed)?;
    writer.add_file(trimmed, mode, data)?;
    Ok(true)
}

fn add_symlink_dedup<W: Write>(
    writer: &mut CpioWriter<W>,
    created_dirs: &mut HashSet<String>,
    added_files: &mut HashSet<String>,
    archive_path: &str,
    target: &str,
) -> io::Result<()> {
    let trimmed = archive_path.trim_start_matches('/');
    if !added_files.insert(trimmed.to_string()) {
        return Ok(());
    }
    ensure_cpio_parent_dirs(writer, created_dirs, trimmed)?;
    writer.add_symlink(trimmed, target)
}

fn parse_ldd_library_paths(ldd_stdout: &str) -> Vec<PathBuf> {
    let mut libs = Vec::new();
    for line in ldd_stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains("linux-vdso") {
            continue;
        }
        if let Some((_, rhs)) = trimmed.split_once("=>") {
            let candidate = rhs.split_whitespace().next().unwrap_or("");
            if candidate.starts_with('/') {
                libs.push(PathBuf::from(candidate));
            }
        } else if trimmed.starts_with('/') {
            let candidate = trimmed.split_whitespace().next().unwrap_or("");
            if candidate.starts_with('/') {
                libs.push(PathBuf::from(candidate));
            }
        }
    }
    libs
}

fn bundle_host_binary_with_libs<W: Write>(
    writer: &mut CpioWriter<W>,
    created_dirs: &mut HashSet<String>,
    added_files: &mut HashSet<String>,
    host_bin: &Path,
    archive_bin_path: &str,
) -> io::Result<()> {
    let bin_data = fs::read(host_bin)?;
    add_file_dedup(
        writer,
        created_dirs,
        added_files,
        archive_bin_path,
        0o755,
        &bin_data,
    )?;

    if let Ok(output) = Command::new("ldd").arg(host_bin).output()
        && output.status.success()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        for lib_path in parse_ldd_library_paths(&stdout) {
            if !lib_path.exists() {
                continue;
            }
            let lib_archive = lib_path.to_string_lossy();
            let lib_archive_rel = lib_archive.trim_start_matches('/');
            if let Ok(meta) = fs::symlink_metadata(&lib_path)
                && meta.file_type().is_symlink()
                && let Ok(target) = fs::read_link(&lib_path)
            {
                let target_str = target.to_string_lossy().into_owned();
                add_symlink_dedup(
                    writer,
                    created_dirs,
                    added_files,
                    lib_archive_rel,
                    &target_str,
                )?;
                if let Ok(canon) = fs::canonicalize(&lib_path)
                    && canon.is_file()
                {
                    let canon_str = canon.to_string_lossy();
                    let canon_rel = canon_str.trim_start_matches('/');
                    if !added_files.contains(canon_rel) {
                        let data = fs::read(&canon)?;
                        add_file_dedup(writer, created_dirs, added_files, canon_rel, 0o755, &data)?;
                    }
                }
            } else if lib_path.is_file() && !added_files.contains(lib_archive_rel) {
                let data = fs::read(&lib_path)?;
                add_file_dedup(
                    writer,
                    created_dirs,
                    added_files,
                    lib_archive_rel,
                    0o755,
                    &data,
                )?;
            }
        }
    }

    Ok(())
}

fn find_busybox_binary(configured: Option<&str>) -> io::Result<PathBuf> {
    if let Some(path) = configured {
        let candidate = Path::new(path);
        if candidate.is_file() {
            return Ok(candidate.to_path_buf());
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("configured busybox binary not found: {path}"),
        ));
    }

    for path in [
        "/usr/lib/initcpio/busybox",
        "/usr/bin/busybox-static",
        "/bin/busybox-static",
        "/usr/sbin/busybox-static",
        "/sbin/busybox-static",
        "/usr/bin/busybox",
        "/bin/busybox",
        "/usr/sbin/busybox",
        "/sbin/busybox",
    ] {
        let candidate = Path::new(path);
        if candidate.is_file() {
            return Ok(candidate.to_path_buf());
        }
    }

    if let Some(path_env) = std::env::var_os("PATH") {
        for name in ["busybox-static", "busybox"] {
            for dir in std::env::split_paths(&path_env) {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "emergency shell enabled, but 'busybox' binary was not found on host (install busybox or pass --busybox <path>)",
    ))
}

fn discover_busybox_applets(busybox_bin: &Path) -> Vec<String> {
    let Ok(output) = Command::new(busybox_bin).arg("--list").output() else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut seen = HashSet::new();
    let mut applets = Vec::new();
    for raw_line in stdout.lines() {
        let applet = raw_line.trim();
        if applet.is_empty()
            || applet.len() > 64
            || applet.contains(char::is_whitespace)
            || applet.contains('/')
            || applet.contains('\0')
            || matches!(applet, "." | ".." | "busybox" | "init" | "linuxrc")
        {
            continue;
        }
        if seen.insert(applet.to_string()) {
            applets.push(applet.to_string());
        }
    }
    applets
}

enum CompressedSink {
    None(BufWriter<File>),
    Gzip(GzEncoder<BufWriter<File>>),
    Zstd(zstd::stream::Encoder<'static, BufWriter<File>>),
}

impl CompressedSink {
    fn new(
        out_file: File,
        compression: Compression,
        compression_level: Option<u32>,
        zstd_workers: u32,
    ) -> io::Result<Self> {
        let buffered = BufWriter::with_capacity(256 * 1024, out_file);
        match compression {
            Compression::None => Ok(Self::None(buffered)),
            Compression::Gzip => {
                let level = compression_level.map_or_else(flate2::Compression::default, |l| {
                    flate2::Compression::new(l.min(9))
                });
                Ok(Self::Gzip(GzEncoder::new(buffered, level)))
            }
            Compression::Zstd => {
                // Clamp at 19 so zstd never picks ultra levels (20-22) whose windowLog > 27 can
                // break Linux kernel initramfs decompression.
                let level = compression_level.unwrap_or(3).clamp(1, 19) as i32;
                let mut enc = zstd::stream::Encoder::new(buffered, level)?;
                if zstd_workers > 1 {
                    let threaded = enc.multithread(zstd_workers).is_ok();
                    if threaded && level == 3 {
                        // Start compression earlier on modest initramfs images.
                        let job = zstd::zstd_safe::CParameter::JobSize(1024 * 1024);
                        let _ = enc.set_parameter(job);
                    }
                }
                Ok(Self::Zstd(enc))
            }
        }
    }

    fn finish(self) -> io::Result<()> {
        match self {
            Self::None(mut w) => w.flush(),
            Self::Gzip(enc) => enc.finish()?.flush(),
            Self::Zstd(enc) => enc.finish()?.flush(),
        }
    }
}

impl Write for CompressedSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::None(w) => w.write(buf),
            Self::Gzip(enc) => enc.write(buf),
            Self::Zstd(enc) => enc.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::None(w) => w.flush(),
            Self::Gzip(enc) => enc.flush(),
            Self::Zstd(enc) => enc.flush(),
        }
    }
}

// Budget the two worker pools together. The writer waits for decoded
// entries and runs decoding itself when only one slot remains.
fn worker_counts(
    cpus: usize,
    config: &GeneratorConfig,
    modules: &[SelectedModule],
    init_bytes: usize,
) -> (u32, usize) {
    // At level 3 the encoder uses 1 MiB jobs. A full init can already
    // supply a second job even when we need very few modules.
    let level_three = config.compression_level.unwrap_or(3) == 3;
    let init_threshold = if level_three {
        1536 * 1024
    } else {
        4 * 1024 * 1024
    };
    let zstd = if config.compression == Compression::Zstd
        && cpus > 1
        && (modules.len() >= 8 || init_bytes >= init_threshold)
    {
        // At level 3 a single reader can feed several compressors for
        // plain and Zstd modules. Keep more decoders for gzip and XZ.
        let budget = if level_three
            && modules
                .iter()
                .all(|m| m.src_rel_path.ends_with(".ko") || m.src_rel_path.ends_with(".ko.zst"))
        {
            cpus - cpus.div_ceil(4)
        } else {
            cpus.div_ceil(2)
        };
        (modules.len() / 8).clamp(2, 16).min(budget.max(2))
    } else {
        0
    };
    let decode = cpus.saturating_sub(zstd).clamp(1, 16);
    (zstd as u32, decode)
}

// Submit one new job per committed entry. This bounds both queued payloads and
// out-of-order results even when the first file is much slower than its peers.
fn ordered_decode<T: Send>(
    count: usize,
    worker_limit: usize,
    min_window: usize,
    decode: impl Fn(usize, &mut DecompressCtx) -> io::Result<T> + Sync,
    mut write: impl FnMut(usize, T) -> io::Result<()>,
) -> io::Result<()> {
    let workers = worker_limit.min(count);
    if count <= 2 || workers == 1 {
        if count == 0 {
            return Ok(());
        }
        let mut ctx = DecompressCtx::new()?;
        for i in 0..count {
            write(i, decode(i, &mut ctx)?)?;
        }
        return Ok(());
    }
    let window = (workers * 2).max(min_window);
    let (jobs, queue) = mpsc::channel();
    let queue = Mutex::new(queue);
    let (results, ready) = mpsc::channel();
    std::thread::scope(|scope| {
        // Drop the channels before joining workers on every exit, including I/O errors.
        let (jobs, ready) = (jobs, ready);
        for _ in 0..workers {
            let (queue, results, decode) = (&queue, results.clone(), &decode);
            scope.spawn(move || {
                let mut ctx = match DecompressCtx::new() {
                    Ok(ctx) => ctx,
                    Err(err) => {
                        let _ = results.send(Err(err));
                        return;
                    }
                };
                loop {
                    let job = queue.lock().unwrap().recv();
                    let Ok(i) = job else { break };
                    if results
                        .send(decode(i, &mut ctx).map(|data| (i, data)))
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
        drop(results);
        let submit = |i| {
            jobs.send(i)
                .map_err(|_| io::Error::other("decoder stopped"))
        };
        for i in 0..count.min(window) {
            submit(i)?;
        }
        let mut pending = BTreeMap::new();
        for next in 0..count {
            let data = loop {
                if let Some(data) = pending.remove(&next) {
                    break data;
                }
                let (i, data) = ready
                    .recv()
                    .map_err(|_| io::Error::other("decoder stopped"))??;
                if i == next {
                    break data;
                }
                pending.insert(i, data);
            };
            write(next, data)?;
            if next + window < count {
                submit(next + window)?;
            }
        }
        Ok(())
    })
}

fn write_modules_parallel<W: Write>(
    writer: &mut CpioWriter<W>,
    created_dirs: &mut HashSet<String>,
    added_files: &mut HashSet<String>,
    modules_dir: &Path,
    modules: &[SelectedModule],
    bundle_firmware: bool,
    decode_workers: usize,
) -> io::Result<(Vec<String>, usize)> {
    let mut requests = Vec::new();
    let mut written = 0;
    ordered_decode(
        modules.len(),
        decode_workers,
        // Let small modules queue behind a slow one while the writer
        // preserves archive order. Keep the tighter limit for firmware.
        32,
        |i, ctx| {
            let data = read_decompressed_file(&modules_dir.join(&modules[i].src_rel_path), ctx)?;
            let fw = if bundle_firmware {
                extract_modinfo_firmware(&data)
            } else {
                Vec::new()
            };
            Ok((data, fw))
        },
        |i, (data, fw)| {
            requests.extend(fw);
            let dst = format!("usr/lib/modules/{}", modules[i].dst_rel_path);
            if add_file_dedup(writer, created_dirs, added_files, &dst, 0o644, &data)? {
                written += 1;
            }
            Ok(())
        },
    )?;
    Ok((requests, written))
}

fn validate_newroot_hook_path(path: &str, field: &str) -> io::Result<()> {
    let trimmed = path.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "pre_switch_root_hook {field} '{path}' must be an absolute path starting with '/'"
            ),
        ));
    }
    if trimmed.split('/').any(|comp| comp == "..") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("pre_switch_root_hook {field} '{path}' must not contain '..' components"),
        ));
    }
    Ok(())
}

pub(crate) fn resolve_configured_hooks(
    config: &GeneratorConfig,
) -> io::Result<Vec<PreSwitchRootHookSpec>> {
    let mut hooks = config.pre_switch_root_hooks.clone();

    for spec in &config.override_hooks {
        let Some((raw_name, raw_replacement)) = spec.split_once('=') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid override_hook '{spec}' (expected <name>=<hook_spec>)"),
            ));
        };
        let name = raw_name.trim();
        let replacement_raw = raw_replacement.trim();
        if name.is_empty() || replacement_raw.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid override_hook '{spec}' (expected non-empty <name>=<hook_spec>)"),
            ));
        }

        let matching_indices: Vec<usize> = hooks
            .iter()
            .enumerate()
            .filter_map(|(i, h)| (h.effective_name().as_deref() == Some(name)).then_some(i))
            .collect();
        if matching_indices.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("override_hook '{name}' matched no configured pre_switch_root_hook"),
            ));
        }

        let replacement = if let Some(builtin_name) = replacement_raw.strip_prefix("builtin:") {
            let mut expanded = expand_builtin_hook_shorthand(builtin_name)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            expanded.name = Some(name.to_string());
            PreSwitchRootHookSpec::Structured(expanded)
        } else {
            PreSwitchRootHookSpec::Shorthand(replacement_raw.to_string())
        };

        for idx in matching_indices {
            hooks[idx] = replacement.clone();
        }
    }

    for raw_name in &config.disable_hooks {
        let name = raw_name.trim();
        if name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "disable_hook name must not be empty",
            ));
        }
        let before = hooks.len();
        hooks.retain(|h| h.effective_name().as_deref() != Some(name));
        if hooks.len() == before {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("disable_hook '{name}' matched no configured pre_switch_root_hook"),
            ));
        }
    }

    let mut expanded_hooks = Vec::with_capacity(hooks.len());
    for hook in hooks {
        match hook {
            PreSwitchRootHookSpec::Shorthand(ref raw) => {
                let trimmed = raw.trim();
                if let Some(builtin_name) = trimmed.strip_prefix("builtin:") {
                    let expanded = expand_builtin_hook_shorthand(builtin_name)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                    expanded_hooks.push(PreSwitchRootHookSpec::Structured(expanded));
                } else {
                    expanded_hooks.push(hook);
                }
            }
            PreSwitchRootHookSpec::Structured(_) => expanded_hooks.push(hook),
        }
    }

    Ok(expanded_hooks)
}

fn bundle_hook_executable<W: Write>(
    writer: &mut CpioWriter<W>,
    created_dirs: &mut HashSet<String>,
    added_files: &mut HashSet<String>,
    idx: usize,
    hook_spec: &str,
) -> io::Result<String> {
    let trimmed = hook_spec.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty pre_switch_root_hook path",
        ));
    }
    if let Some(in_image) = trimmed.strip_prefix("initramfs:") {
        let in_image = in_image.trim();
        if in_image.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty initramfs: pre_switch_root_hook path",
            ));
        }
        let normalized = if in_image.starts_with('/') {
            in_image.to_string()
        } else {
            format!("/{in_image}")
        };
        return Ok(normalized);
    }

    let (host_path, archive_path) = if let Some((src, dst)) = trimmed.split_once(':') {
        let rel = dst.trim_start_matches('/');
        if rel.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid pre_switch_root_hook archive path in '{hook_spec}'"),
            ));
        }
        (Path::new(src), rel.to_string())
    } else {
        let host_path = Path::new(trimmed);
        let basename = host_path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid pre_switch_root_hook path '{hook_spec}'"),
                )
            })?;
        let candidate = format!("usr/lib/rooster/hooks/{basename}");
        let rel = if added_files.contains(&candidate) {
            format!("usr/lib/rooster/hooks/{idx}-{basename}")
        } else {
            candidate
        };
        (host_path, rel)
    };

    bundle_host_binary_with_libs(writer, created_dirs, added_files, host_path, &archive_path)
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "failed to bundle pre_switch_root_hook {}: {e}",
                    host_path.display()
                ),
            )
        })?;
    Ok(format!("/{archive_path}"))
}

#[cfg(test)]
fn build_image(opts: &BuildOptions) -> io::Result<BuildStats> {
    Ok(build_images(opts, &Layers::default())?.remove(0))
}

pub fn build_images(opts: &BuildOptions, layers: &Layers) -> io::Result<Vec<BuildStats>> {
    layers.validate(opts)?;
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

    let network_enabled =
        opts.config.network.enable || opts.config.ssh.enable || opts.config.features.clevis;
    let verity_enabled = opts.config.verity.enable || opts.config.verity.root_hash_sig.is_some();
    let lvm_enabled = opts.config.features.lvm;
    let mdraid_enabled = opts.config.features.mdraid;

    validate_init_features(&opts.init_bin, &init_data, &opts.config, network_enabled)?;

    let ssh_sources = opts.config.ssh.effective_authorized_keys_sources();
    let needs_external_ssh_keys = opts.config.ssh.enable
        && ssh_sources
            .iter()
            .any(|s| is_external_ssh_authorized_keys_spec(s));

    let resolved_hook_specs = resolve_configured_hooks(&opts.config)?;

    let host = detect_host_info(!opts.config.universal);
    let mut configured_modules = opts.config.modules.clone();
    for m in &opts.config.mounts {
        if let Some(ref fstype) = m.fstype
            && !fstype.is_empty()
        {
            configured_modules.push(fstype.clone());
        }
    }
    for hook in &resolved_hook_specs {
        if let PreSwitchRootHookSpec::Structured(spec) = hook
            && let HookActionSpec::Mount(ref m) = spec.action
            && let Some(ref fstype) = m.fs_type
        {
            let fs = fstype.trim();
            if !fs.is_empty() && fs != "bind" {
                configured_modules.push(fs.to_string());
            }
        }
    }
    if needs_external_ssh_keys {
        for m in [
            "vfat",
            "nls_cp437",
            "nls_iso8859_1",
            "nls_ascii",
            "nls_utf8",
        ] {
            configured_modules.push(m.to_string());
        }
    }
    let select = |universal| {
        select_modules(
            &modules_dir,
            universal,
            network_enabled,
            verity_enabled,
            lvm_enabled,
            mdraid_enabled,
            &configured_modules,
            &opts.config.modules_force_load,
            &host,
        )
    };
    let selection = select(opts.config.universal)?;

    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let (zstd_workers, mut decode_workers) =
        worker_counts(avail, &opts.config, &selection.modules, init_data.len());

    let mut outputs = Vec::new();
    let (mut output, mut writer) = Output::start(
        opts,
        layers.common_output.as_ref().unwrap_or(&opts.output),
        layers.common_output.is_some(),
        zstd_workers,
    )?;
    {
        let mut created_dirs = HashSet::new();
        let mut added_files = HashSet::new();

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
        }

        add_file_dedup(
            &mut writer,
            &mut created_dirs,
            &mut added_files,
            "init",
            0o755,
            &init_data,
        )?;

        let mut init_network = opts.config.network.clone();
        init_network.enable = network_enabled;

        let mut init_ssh = opts.config.ssh.clone();
        let mut resolved_auth_sources = Vec::with_capacity(ssh_sources.len());
        let mut bundled_auth_idx = 0usize;
        for auth_src in &ssh_sources {
            if is_external_ssh_authorized_keys_spec(auth_src) {
                resolved_auth_sources.push(auth_src.clone());
                continue;
            }
            if let Some(in_image) = auth_src.trim().strip_prefix("initramfs:") {
                let p = in_image.trim();
                if p.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "empty initramfs: SSH authorized_keys path",
                    ));
                }
                let normalized = if p.starts_with('/') {
                    p.to_string()
                } else {
                    format!("/{p}")
                };
                resolved_auth_sources.push(normalized);
                continue;
            }

            let data = fs::read(auth_src).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("failed to read SSH authorized_keys {auth_src}: {e}"),
                )
            })?;
            for msg in check_ssh_authorized_keys_warnings(&data) {
                eprintln!("warning: {auth_src}: {msg}");
            }
            let archive_path = if bundled_auth_idx == 0 {
                "etc/rooster/authorized_keys".to_string()
            } else {
                format!("etc/rooster/authorized_keys.{bundled_auth_idx}")
            };
            bundled_auth_idx += 1;
            add_file_dedup(
                &mut writer,
                &mut created_dirs,
                &mut added_files,
                &archive_path,
                0o600,
                &data,
            )?;
            resolved_auth_sources.push(format!("/{archive_path}"));
        }
        init_ssh.authorized_keys = resolved_auth_sources.first().cloned();
        init_ssh.authorized_keys_files = resolved_auth_sources.into_iter().skip(1).collect();
        if let Some(ref host_key_path) = opts.config.ssh.host_key {
            let data = fs::read(host_key_path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("failed to read SSH host_key {host_key_path}: {e}"),
                )
            })?;
            if let Some(msg) = check_ssh_host_key_warning(&data) {
                eprintln!("warning: {host_key_path}: {msg}");
            }
            let archive_path = "etc/rooster/ssh_host_key";
            add_file_dedup(
                &mut writer,
                &mut created_dirs,
                &mut added_files,
                archive_path,
                0o600,
                &data,
            )?;
            init_ssh.host_key = Some(format!("/{archive_path}"));
        }

        let mut init_verity = opts.config.verity.clone();
        bundle_verity_sig(
            init_verity.root_hash_sig.as_mut(),
            "etc/rooster/verity_root.p7s",
            &mut writer,
            &mut created_dirs,
            &mut added_files,
        )?;

        let init_emergency_shell =
            if let Some(es) = opts.config.emergency_shell.as_ref().filter(|e| e.enable) {
                let busybox_bin = find_busybox_binary(es.busybox.as_deref())?;
                bundle_host_binary_with_libs(
                    &mut writer,
                    &mut created_dirs,
                    &mut added_files,
                    &busybox_bin,
                    "bin/busybox",
                )?;
                add_symlink_dedup(
                    &mut writer,
                    &mut created_dirs,
                    &mut added_files,
                    "bin/sh",
                    "busybox",
                )?;
                for applet in discover_busybox_applets(&busybox_bin) {
                    let link_path = format!("bin/{applet}");
                    add_symlink_dedup(
                        &mut writer,
                        &mut created_dirs,
                        &mut added_files,
                        &link_path,
                        "busybox",
                    )?;
                }
                Some(rooster_common::config::EmergencyShellConfig {
                    enable: true,
                    busybox: Some("/bin/busybox".to_string()),
                })
            } else {
                None
            };

        let mut resolved_hooks = Vec::with_capacity(resolved_hook_specs.len());
        for (idx, hook_spec) in resolved_hook_specs.iter().enumerate() {
            match hook_spec {
                PreSwitchRootHookSpec::Shorthand(raw) => {
                    let resolved_path = bundle_hook_executable(
                        &mut writer,
                        &mut created_dirs,
                        &mut added_files,
                        idx,
                        raw,
                    )?;
                    resolved_hooks.push(InitHook::Path(resolved_path));
                }
                PreSwitchRootHookSpec::Structured(spec) => {
                    let resolved_spec = match &spec.action {
                        HookActionSpec::Tmpfiles(cfg) => {
                            if let Some(ref wm) = cfg.when_mounted {
                                validate_newroot_hook_path(wm, "when_mounted")?;
                            }
                            for entry in &cfg.entries {
                                parse_tmpfiles_entry(entry).map_err(|e| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        format!("invalid tmpfiles hook entry '{entry}': {e}"),
                                    )
                                })?;
                            }
                            spec.clone()
                        }
                        HookActionSpec::Mount(cfg) => {
                            let mut next = cfg.clone();
                            next.where_path = next.where_path.trim().to_string();
                            validate_newroot_hook_path(&next.where_path, "where")?;
                            if let Some(ref wm) = next.when_mounted {
                                validate_newroot_hook_path(wm, "when_mounted")?;
                            }
                            if let Some(ref mode) = next.directory_mode {
                                parse_octal_mode(mode).map_err(|e| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        format!("invalid mount hook directory_mode '{mode}': {e}"),
                                    )
                                })?;
                            }
                            next.what = next.what.trim().to_string();
                            if next.what.is_empty() {
                                if next.fs_type.as_deref().map(str::trim) == Some("overlay") {
                                    next.what = "overlay".to_string();
                                } else {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidInput,
                                        "mount hook 'what' must not be empty",
                                    ));
                                }
                            }
                            StructuredHookSpec {
                                name: spec.name.clone(),
                                action: HookActionSpec::Mount(next),
                            }
                        }
                        HookActionSpec::Exec(cfg) => {
                            let mut next = cfg.clone();
                            if let Some(ref wm) = next.when_mounted {
                                validate_newroot_hook_path(wm, "when_mounted")?;
                            }
                            for req in &next.require_files {
                                validate_newroot_hook_path(req, "require_files")?;
                            }
                            if let Some(ref marker) = next.marker_file {
                                validate_newroot_hook_path(marker, "marker_file")?;
                            }
                            next.program = next.program.trim().to_string();
                            if next.chroot {
                                validate_newroot_hook_path(&next.program, "program")?;
                            } else {
                                let resolved_program = bundle_hook_executable(
                                    &mut writer,
                                    &mut created_dirs,
                                    &mut added_files,
                                    idx,
                                    &next.program,
                                )?;
                                next.program = resolved_program;
                            }
                            StructuredHookSpec {
                                name: spec.name.clone(),
                                action: HookActionSpec::Exec(next),
                            }
                        }
                    };
                    resolved_hooks.push(InitHook::Structured(resolved_spec));
                }
            }
        }

        let init_cfg = InitConfig {
            modules_force_load: opts.config.modules_force_load.clone(),
            builtin_modules: Vec::new(),
            mount_timeout_secs: opts.config.mount_timeout_secs,
            debug: opts.config.debug,
            network: init_network,
            ssh: init_ssh,
            verity: init_verity,
            features: opts.config.features.clone(),
            emergency_shell: init_emergency_shell,
            mounts: opts.config.mounts.clone(),
            pre_switch_root_hooks: resolved_hooks,
        };
        let init_cfg_json = serde_json::to_vec_pretty(&init_cfg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        add_file_dedup(
            &mut writer,
            &mut created_dirs,
            &mut added_files,
            "etc/rooster.init.json",
            0o644,
            &init_cfg_json,
        )?;

        if layers.common_output.is_some() {
            outputs.push(output.finish(writer)?);
            (output, writer) = Output::start(opts, &opts.output, false, zstd_workers)?;
            created_dirs.clear();
        }

        let mut fallback = None;
        loop {
            let is_fallback = fallback.is_some();
            let current = fallback.as_ref().unwrap_or(&selection);
            for (name, data, original) in [
                ("modules.dep", &current.modules_dep, &selection.modules_dep),
                (
                    "modules.alias",
                    &current.modules_alias,
                    &selection.modules_alias,
                ),
                (
                    "modules.softdep",
                    &current.modules_softdep,
                    &selection.modules_softdep,
                ),
            ] {
                if is_fallback && data == original {
                    continue;
                }
                let path = format!("usr/lib/modules/{name}");
                // Later CPIO archives replace the complete index, including
                // dependencies on drivers supplied by the normal archive.
                if is_fallback {
                    added_files.remove(&path);
                }
                add_file_dedup(
                    &mut writer,
                    &mut created_dirs,
                    &mut added_files,
                    &path,
                    0o644,
                    data.as_bytes(),
                )?;
            }
            if !is_fallback {
                let mut builtins = selection.builtin_modules.join("\n");
                if !builtins.is_empty() {
                    builtins.push('\n');
                }
                add_file_dedup(
                    &mut writer,
                    &mut created_dirs,
                    &mut added_files,
                    "usr/lib/modules/modules.builtin",
                    0o644,
                    builtins.as_bytes(),
                )?;
            }

            let (requests, written) = write_modules_parallel(
                &mut writer,
                &mut created_dirs,
                &mut added_files,
                &modules_dir,
                &current.modules,
                opts.config.bundle_firmware,
                decode_workers,
            )?;
            output.stats.module_count = written;

            let mut firmware = if !is_fallback && let Some(path) = &layers.firmware_output {
                Some(Output::start(opts, path, true, 0)?)
            } else {
                None
            };
            if opts.config.bundle_firmware || !opts.config.firmware.is_empty() {
                let fw_dirs = match &opts.firmware_dir {
                    Some(d) => vec![d.clone()],
                    None => default_firmware_dirs(),
                };
                let mut files = resolve_firmware_files(&requests, &opts.config.firmware, &fw_dirs)?;
                files.retain(|(rel, _)| !added_files.contains(&format!("lib/firmware/{rel}")));
                let mut fw_dirs = HashSet::new();
                let (sink, dirs) = if let Some((_, fw)) = &mut firmware {
                    files.sort_unstable();
                    (fw, &mut fw_dirs)
                } else {
                    (&mut writer, &mut created_dirs)
                };
                ordered_decode(
                    files.len(),
                    decode_workers,
                    0,
                    |i, ctx| read_decompressed_file(&files[i].1, ctx),
                    |i, data| {
                        let dst = format!("lib/firmware/{}", files[i].0);
                        add_file_dedup(sink, dirs, &mut added_files, &dst, 0o644, &data)?;
                        Ok(())
                    },
                )?;
                if let Some((fw, _)) = &mut firmware {
                    fw.stats.firmware_count = files.len();
                } else {
                    output.stats.firmware_count = files.len();
                }
            }

            if !is_fallback {
                for extra in &opts.config.extra_files {
                    let (host_path, archive_path) = if let Some((src, dst)) = extra.split_once(':')
                    {
                        (Path::new(src), dst.trim_start_matches('/'))
                    } else {
                        (Path::new(extra), extra.trim_start_matches('/'))
                    };
                    let archive_path = archive_path.trim_end_matches('/');
                    if !added_files.insert(archive_path.to_owned()) {
                        continue;
                    }
                    let mut file = File::open(host_path)?;
                    let meta = file.metadata()?;
                    let mode = meta.permissions().mode() & 0o7777;
                    ensure_cpio_parent_dirs(&mut writer, &mut created_dirs, archive_path)?;
                    writer.add_file_from_reader(archive_path, mode, meta.len(), &mut file)?;
                    if file.read(&mut [0])? != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{} grew during generation", host_path.display()),
                        ));
                    }
                }
            }
            outputs.push(output.finish(writer)?);
            if let Some((fw, sink)) = firmware {
                outputs.push(fw.finish(sink)?);
            }

            let Some(path) = &layers.fallback_output else {
                break;
            };
            if is_fallback {
                break;
            }
            let mut universal = select(true)?;
            // Keep the full indexes but only read and compress additional payloads.
            universal
                .modules
                .retain(|m| !added_files.contains(&format!("usr/lib/modules/{}", m.dst_rel_path)));
            let (workers, decoders) = worker_counts(avail, &opts.config, &universal.modules, 0);
            (output, writer) = Output::start(opts, path, false, workers)?;
            decode_workers = decoders;
            created_dirs.clear();
            fallback = Some(universal);
        }
    }
    outputs.into_iter().map(Output::publish).collect()
}

fn open_image_stream(path: &Path) -> io::Result<(Compression, u64, Box<dyn Read>)> {
    let mut file = File::open(path)?;
    let file_bytes = file.metadata()?.len();
    let mut magic = [0u8; 6];
    let n = file.read(&mut magic)?;
    file.seek(io::SeekFrom::Start(0))?;
    let buffered = BufReader::with_capacity(256 * 1024, file);

    if n >= 4 && magic[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        let dec = zstd::stream::read::Decoder::with_buffer(buffered)?;
        Ok((Compression::Zstd, file_bytes, Box::new(dec)))
    } else if n >= 2 && magic[..2] == [0x1F, 0x8B] {
        let dec = GzDecoder::new(buffered);
        Ok((Compression::Gzip, file_bytes, Box::new(dec)))
    } else if n == 6 && &magic == b"070701" {
        Ok((Compression::None, file_bytes, Box::new(buffered)))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unrecognized initramfs format (expected zstd, gzip, or newc cpio)",
        ))
    }
}

pub fn inspect_image(path: &Path, list: bool) -> io::Result<InspectReport> {
    let (compression, file_bytes, mut stream) = open_image_stream(path)?;
    let (mut entry_count, mut module_count, mut firmware_count) = (0, 0, 0);
    let mut entries = Vec::new();
    let mut init_config = None;
    let mut init_features = None;
    let mut builtin_count = None;
    let mut seen_init = false;
    let mut seen_config = false;
    let consumed = visit_cpio_entries(&mut stream, |name, mode, size, payload| {
        entry_count += 1;
        module_count += usize::from(name.ends_with(".ko"));
        firmware_count +=
            usize::from(name.starts_with("lib/firmware/") && mode & S_IFMT != S_IFDIR);
        if list {
            entries.push(EntryMetadata {
                name: name.to_owned(),
                mode,
                size,
            });
        }
        // Preserve first-entry semantics even for malformed metadata.
        let mut data = Vec::new();
        match name {
            "init" if !seen_init => {
                seen_init = true;
                payload.read_to_end(&mut data)?;
                init_features = parse_init_features_from_binary(&data);
            }
            "etc/rooster.init.json" if !seen_config => {
                seen_config = true;
                payload.read_to_end(&mut data)?;
                init_config = serde_json::from_slice(&data).ok();
            }
            "usr/lib/modules/modules.builtin" if builtin_count.is_none() => {
                payload.read_to_end(&mut data)?;
                builtin_count = Some(
                    String::from_utf8_lossy(&data)
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .count(),
                );
            }
            _ => {}
        }
        Ok(true)
    })?;
    let trailing = io::copy(&mut stream, &mut io::sink())? as usize;
    Ok(InspectReport {
        compression,
        file_bytes,
        cpio_bytes: consumed + trailing,
        entry_count,
        module_count,
        firmware_count,
        entries,
        init_config,
        init_features,
        builtin_count,
    })
}

fn normalize_archive_path(path: &str) -> io::Result<String> {
    let mut parts = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid archive path '{path}': '..' is not allowed"),
                ));
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "archive path cannot be empty or root '/'",
        ));
    }
    Ok(parts.join("/"))
}

fn sanitize_archive_entry_path(path: &str) -> io::Result<Option<String>> {
    let mut parts = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("refusing to extract unsafe archive path '{path}'"),
                ));
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        Ok(None)
    } else {
        Ok(Some(parts.join("/")))
    }
}

fn resolve_symlink_target(link_path: &str, target: &str) -> io::Result<String> {
    let mut parts: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        match link_path.rsplit_once('/') {
            Some((parent, _)) => parent.split('/').filter(|s| !s.is_empty()).collect(),
            None => Vec::new(),
        }
    };

    for seg in target.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }

    if parts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("symlink '{link_path}' resolves to archive root"),
        ));
    }
    Ok(parts.join("/"))
}

pub fn read_image_file(image: &Path, archive_path: &str) -> io::Result<Vec<u8>> {
    const MAX_SYMLINK_HOPS: usize = 16;

    let mut current = normalize_archive_path(archive_path)?;

    // Index symlinks on the first pass. A later regular entry supersedes a link.
    let mut links = HashMap::<String, String>::new();
    for hop in 0..MAX_SYMLINK_HOPS {
        if let Some(target) = links.get(&current) {
            current = resolve_symlink_target(&current, target)?;
            continue;
        }
        let (_, _, stream) = open_image_stream(image)?;
        let mut matched: Option<(u32, Vec<u8>)> = None;
        visit_cpio_entries(stream, |name, mode, filesize, payload| {
            let Some(path) = sanitize_archive_entry_path(name).ok().flatten() else {
                return Ok(true);
            };
            let link = mode & S_IFMT == S_IFLNK;
            let cache_link =
                hop == 0 && link && filesize <= 4096 && path.len() <= 4096 && links.len() < 4096;
            if hop == 0 && !cache_link {
                links.remove(&path);
            }
            if path == current || cache_link {
                let mut data = Vec::with_capacity(filesize.min(65536));
                payload.read_to_end(&mut data)?;
                if path == current {
                    matched = Some((mode, data));
                } else if let Ok(target) = String::from_utf8(data) {
                    links.insert(path, target);
                } else {
                    links.remove(&path);
                }
            }
            Ok(true)
        })?;

        let (mode, data) = matched.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("entry '{current}' not found in {}", image.display()),
            )
        })?;

        let kind = mode & S_IFMT;
        if kind == S_IFLNK {
            let target = std::str::from_utf8(&data).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("symlink '{current}' has non-UTF-8 target"),
                )
            })?;
            current = resolve_symlink_target(&current, target)?;
            continue;
        }
        if kind == S_IFDIR {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("entry '{current}' is a directory"),
            ));
        }
        if kind == S_IFREG {
            return Ok(data);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("entry '{current}' is not a regular file"),
        ));
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("too many levels of symbolic links resolving '{archive_path}'"),
    ))
}

fn ensure_safe_parent(
    canon_dest: &Path,
    rel_path: &str,
    verified_dirs: &mut HashSet<PathBuf>,
) -> io::Result<()> {
    let Some(parent_rel) = Path::new(rel_path).parent() else {
        return Ok(());
    };
    let parent_buf = parent_rel.to_path_buf();
    if verified_dirs.contains(&parent_buf) {
        return Ok(());
    }
    let mut curr = canon_dest.to_path_buf();
    for comp in parent_rel.components() {
        curr.push(comp);
        match fs::symlink_metadata(&curr) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canon = fs::canonicalize(&curr)?;
                    if !canon.starts_with(canon_dest) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "refusing to extract through symlink escaping destination directory: {rel_path}"
                            ),
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "parent path '{}' exists and is not a directory",
                            curr.display()
                        ),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&curr)?;
            }
            Err(e) => return Err(e),
        }
    }
    let canon_parent = fs::canonicalize(&curr)?;
    if !canon_parent.starts_with(canon_dest) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "refusing to extract through symlink escaping destination directory: {rel_path}"
            ),
        ));
    }
    verified_dirs.insert(parent_buf);
    Ok(())
}

fn remove_existing_for_overwrite(path: &Path, force: bool) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !force {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "destination path already exists (use --force to overwrite): {}",
                        path.display()
                    ),
                ));
            }
            if meta.is_dir() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn extract_image(image: &Path, opts: &ExtractOptions) -> io::Result<ExtractStats> {
    let (_, _, mut stream) = open_image_stream(image)?;
    let filters: Vec<String> = opts
        .paths
        .iter()
        .map(|p| normalize_archive_path(p))
        .collect::<io::Result<Vec<_>>>()?;
    let mut matched_filters = vec![false; filters.len()];

    fs::create_dir_all(&opts.dest)?;
    let canon_dest = fs::canonicalize(&opts.dest)?;

    let mut stats = ExtractStats::default();
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    let mut verified_dirs: HashSet<PathBuf> = HashSet::new();

    visit_cpio_entries(&mut stream, |name, mode, filesize, payload| {
        let Some(rel_path) = sanitize_archive_entry_path(name)? else {
            return Ok(true);
        };

        if !filters.is_empty() {
            let mut any_match = false;
            for (idx, filter) in filters.iter().enumerate() {
                if rel_path == *filter
                    || (rel_path.len() > filter.len()
                        && rel_path.starts_with(filter.as_str())
                        && rel_path.as_bytes()[filter.len()] == b'/')
                {
                    matched_filters[idx] = true;
                    any_match = true;
                }
            }
            if !any_match {
                return Ok(true);
            }
        }

        let target_path = canon_dest.join(&rel_path);
        let kind = mode & S_IFMT;

        if kind == S_IFDIR {
            ensure_safe_parent(&canon_dest, &rel_path, &mut verified_dirs)?;
            match fs::symlink_metadata(&target_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        if !opts.force {
                            return Err(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                format!(
                                    "destination path already exists and is not a directory (use --force to overwrite): {}",
                                    target_path.display()
                                ),
                            ));
                        }
                        fs::remove_file(&target_path)?;
                        fs::create_dir_all(&target_path)?;
                    } else if opts.force && (meta.permissions().mode() & 0o700) != 0o700 {
                        fs::set_permissions(&target_path, fs::Permissions::from_mode(0o755))?;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir_all(&target_path)?;
                }
                Err(e) => return Err(e),
            }
            deferred_dir_modes.push((target_path, mode & 0o777));
            stats.dirs += 1;
            stats.entries += 1;
        } else if kind == S_IFREG {
            ensure_safe_parent(&canon_dest, &rel_path, &mut verified_dirs)?;
            remove_existing_for_overwrite(&target_path, opts.force)?;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&target_path)?;
            // Let io::copy read large members directly into a Zstd block-sized
            // write buffer. Small members can go straight to the file.
            let result = if filesize >= 128 * 1024 {
                let mut out = BufWriter::with_capacity(128 * 1024, &mut file);
                io::copy(payload, &mut out).and_then(|n| out.flush().map(|()| n))
            } else {
                io::copy(payload, &mut file)
            };
            let result = result.and_then(|written| {
                if written != filesize as u64 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                file.set_permissions(fs::Permissions::from_mode(mode & 0o777))
            });
            if let Err(err) = result {
                let _ = fs::remove_file(&target_path);
                return Err(err);
            }
            stats.files += 1;
            stats.entries += 1;
        } else if kind == S_IFLNK {
            ensure_safe_parent(&canon_dest, &rel_path, &mut verified_dirs)?;
            remove_existing_for_overwrite(&target_path, opts.force)?;
            let mut data = Vec::with_capacity(filesize);
            if filesize > 0 {
                payload.read_to_end(&mut data)?;
            }
            symlink(OsStr::from_bytes(&data), &target_path)?;
            stats.symlinks += 1;
            stats.entries += 1;
        } else {
            stats.skipped += 1;
            return Ok(true);
        }

        if opts.verbose {
            println!("{rel_path}");
        }
        Ok(true)
    })?;

    // Read through compression footers so truncated frames also fail extraction.
    io::copy(&mut stream, &mut io::sink())?;

    if !filters.is_empty() {
        let missing: Vec<&str> = filters
            .iter()
            .zip(matched_filters.iter())
            .filter(|(_, matched)| !**matched)
            .map(|(f, _)| f.as_str())
            .collect();
        if !missing.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "path(s) not found in {}: {}",
                    image.display(),
                    missing.join(", ")
                ),
            ));
        }
    }

    deferred_dir_modes.sort_by_key(|(a, _)| std::cmp::Reverse(a.components().count()));
    for (dir, mode) in deferred_dir_modes {
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode))?;
    }

    Ok(stats)
}

fn tokenize_authorized_key_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '"' {
            in_quotes = true;
        } else if ch.is_ascii_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

pub fn check_ssh_authorized_keys_warnings(data: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(data);
    let mut warnings = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens = tokenize_authorized_key_line(line);
        let Some(alg) = tokens.iter().find(|t| {
            matches!(
                t.as_str(),
                "ssh-ed25519"
                    | "ecdsa-sha2-nistp256"
                    | "ecdsa-sha2-nistp384"
                    | "ecdsa-sha2-nistp521"
                    | "ssh-rsa"
            )
        }) else {
            continue;
        };
        if matches!(alg.as_str(), "ssh-ed25519" | "ecdsa-sha2-nistp256") {
            warnings.push(format!(
                "line {}: deprecated 256-bit SSH authorized key '{alg}'; migrate to ecdsa-sha2-nistp384 (ssh-keygen -t ecdsa -b 384)",
                idx + 1
            ));
        }
    }
    warnings
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.as_chunks::<4>().0 {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = if chunk[2] == b'=' {
            None
        } else {
            Some(val(chunk[2])?)
        };
        let d = if chunk[3] == b'=' {
            None
        } else {
            Some(val(chunk[3])?)
        };
        out.push((a << 2) | (b >> 4));
        if let Some(cv) = c {
            out.push((b << 4) | (cv >> 2));
            if let Some(dv) = d {
                out.push((cv << 6) | dv);
            }
        } else if d.is_some() {
            return None;
        }
    }
    Some(out)
}

fn read_ssh_string<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let end_len = pos.checked_add(4)?;
    let len_bytes: [u8; 4] = buf.get(*pos..end_len)?.try_into().ok()?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    *pos = end_len;
    let end = pos.checked_add(len)?;
    let slice = buf.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

pub fn check_ssh_host_key_warning(data: &[u8]) -> Option<String> {
    let pem = std::str::from_utf8(data).ok()?;
    let mut in_body = false;
    let mut b64 = String::new();
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            in_body = true;
            continue;
        }
        if line == "-----END OPENSSH PRIVATE KEY-----" {
            break;
        }
        if in_body {
            b64.push_str(line);
        }
    }
    if b64.is_empty() {
        return None;
    }
    let raw = decode_base64(&b64)?;
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if !raw.starts_with(MAGIC) {
        return None;
    }
    let mut pos = MAGIC.len();
    let _ciphername = read_ssh_string(&raw, &mut pos)?;
    let _kdfname = read_ssh_string(&raw, &mut pos)?;
    let _kdfoptions = read_ssh_string(&raw, &mut pos)?;
    let nkeys_bytes: [u8; 4] = raw.get(pos..pos + 4)?.try_into().ok()?;
    pos += 4;
    if u32::from_be_bytes(nkeys_bytes) == 0 {
        return None;
    }
    let pub_blob = read_ssh_string(&raw, &mut pos)?;
    let mut pub_pos = 0;
    let key_type = std::str::from_utf8(read_ssh_string(pub_blob, &mut pub_pos)?).ok()?;
    if matches!(key_type, "ssh-ed25519" | "ecdsa-sha2-nistp256") {
        Some(format!(
            "SSH host key uses deprecated 256-bit algorithm '{key_type}'; migrate to ecdsa-sha2-nistp384 (ssh-keygen -t ecdsa -b 384)"
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use rooster_common::cpio::{CpioEntry, read_cpio_entries};

    fn archive_entries(path: &Path) -> Vec<CpioEntry> {
        read_cpio_entries(open_image_stream(path).unwrap().2).unwrap()
    }

    fn make_temp_dir(label: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("rooster_gen_test_{}_{}", std::process::id(), label));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn compression_and_decoding_share_cpu_budget() {
        let mut modules = vec![
            SelectedModule {
                src_rel_path: "disk.ko.zst".into(),
                dst_rel_path: "disk.ko".into(),
            };
            256
        ];
        for cpus in 1..=64 {
            for compression in [Compression::None, Compression::Gzip, Compression::Zstd] {
                let config = GeneratorConfig {
                    compression,
                    ..Default::default()
                };
                let (zstd, decode) = worker_counts(cpus, &config, &modules, 0);
                assert!((1..=16).contains(&decode));
                assert!(zstd <= 16);
                assert!(zstd as usize + if decode == 1 { 0 } else { decode } <= cpus);
                if compression != Compression::Zstd || cpus == 1 {
                    assert_eq!(zstd, 0);
                }
            }
        }
        let mut config = GeneratorConfig::default();
        assert_eq!(worker_counts(4, &config, &modules[..1], 0).0, 0);
        assert_eq!(worker_counts(4, &config, &modules, 0), (3, 1));
        assert_eq!(worker_counts(4, &config, &[], 1536 * 1024 - 1).0, 0);
        assert_eq!(worker_counts(4, &config, &[], 1536 * 1024), (2, 2));
        assert_eq!(worker_counts(1, &config, &[], 1536 * 1024).0, 0);
        config.compression_level = Some(19);
        assert_eq!(worker_counts(4, &config, &modules, 0), (2, 2));
        assert_eq!(worker_counts(4, &config, &[], 1536 * 1024).0, 0);
        config.compression_level = Some(3);
        modules[0].src_rel_path = "disk.ko.xz".into();
        assert_eq!(worker_counts(16, &config, &modules[..93], 0), (8, 8));
    }

    #[test]
    fn ordered_decode_bounds_work_and_propagates_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        for (min_window, bound) in [(0, 8), (32, 32)] {
            let started = AtomicUsize::new(0);
            let mut written = 0;
            ordered_decode(
                97,
                4,
                min_window,
                |i, _| {
                    started.fetch_add(1, Ordering::Relaxed);
                    Ok(i)
                },
                |i, item| {
                    assert!(started.load(Ordering::Relaxed) <= written + bound);
                    assert_eq!((i, item), (written, written));
                    written += 1;
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(written, 97);
        }
        let err = ordered_decode(
            64,
            4,
            0,
            |_, _| Err::<(), _>(io::Error::other("read")),
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "read");
        let err = ordered_decode(
            64,
            4,
            0,
            |_, _| Ok(()),
            |_, _| Err(io::Error::other("write")),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "write");
    }

    #[test]
    fn layered_images_match_standalone_builds() {
        use crate::firmware::tests::build_synthetic_elf64_with_modinfo as module;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mods = dir.join("kernel/drivers/block");
        fs::create_dir_all(&mods).unwrap();
        fs::write(dir.join("init"), b"init").unwrap();
        fs::write(dir.join("common.bin"), b"shared firmware").unwrap();
        fs::write(dir.join("extra.bin"), b"fallback firmware").unwrap();
        fs::write(mods.join("normal.ko"), module(&["firmware=common.bin"])).unwrap();
        fs::write(
            mods.join("rescue.ko"),
            module(&["firmware=common.bin", "firmware=extra.bin"]),
        )
        .unwrap();
        fs::write(dir.join("modules.dep"), "kernel/drivers/block/normal.ko:\nkernel/drivers/block/rescue.ko: kernel/drivers/block/normal.ko\n").unwrap();
        fs::write(dir.join("modules.alias"), "alias pci:v0000DEAD* rescue\n").unwrap();
        fs::write(dir.join("modules.softdep"), "softdep rescue pre: normal\n").unwrap();
        fs::write(dir.join("modules.builtin"), "kernel/example.ko\n").unwrap();

        let contents = |paths: &[&Path]| {
            paths
                .iter()
                .flat_map(|path| archive_entries(path))
                .map(|e| (e.name, (e.mode, e.data)))
                .collect::<BTreeMap<_, _>>()
        };
        for compression in [Compression::None, Compression::Gzip, Compression::Zstd] {
            let out = dir.join(compression.to_string());
            let mut opts = BuildOptions {
                output: out.join("normal.img"),
                init_bin: dir.join("init"),
                kernel: None,
                modules_dir: Some(dir.to_owned()),
                firmware_dir: Some(dir.to_owned()),
                config: GeneratorConfig {
                    compression,
                    modules: vec!["normal".into()],
                    bundle_firmware: true,
                    extra_files: vec![format!("{}:etc/extra", dir.join("init").display())],
                    ..GeneratorConfig::default()
                },
            };
            build_image(&opts).unwrap();
            let normal = contents(&[&opts.output]);
            opts.config.universal = true;
            build_image(&opts).unwrap();
            let universal = contents(&[&opts.output]);
            opts.config.universal = false;
            let fallback = out.join("fallback.img");
            let mut layers = Layers {
                fallback_output: Some(fallback.clone()),
                ..Default::default()
            };
            build_images(&opts, &layers).unwrap();
            assert_eq!(contents(&[&opts.output]), normal);
            assert_eq!(contents(&[&opts.output, &fallback]), universal);

            let common = out.join("common.img");
            let firmware = out.join("firmware.img");
            layers.common_output = Some(common.clone());
            layers.firmware_output = Some(firmware.clone());
            let stats = build_images(&opts, &layers).unwrap();
            assert_eq!(
                stats
                    .iter()
                    .map(|s| (s.module_count, s.firmware_count))
                    .collect::<Vec<_>>(),
                [(0, 0), (1, 0), (0, 1), (1, 1)]
            );
            assert_eq!(contents(&[&common, &opts.output, &firmware]), normal);
            assert_eq!(
                contents(&[&common, &opts.output, &firmware, &fallback]),
                universal
            );
            assert!(contents(&[&common]).contains_key("etc/rooster.init.json"));
            assert!(contents(&[&firmware]).contains_key("lib/firmware/common.bin"));
            let delta = contents(&[&fallback]);
            assert!(delta.contains_key("lib/firmware/extra.bin"));
            assert!(!delta.contains_key("lib/firmware/common.bin"));
            assert!(!delta.contains_key("init"));
            assert!(!delta.contains_key("usr/lib/modules/kernel/drivers/block/normal.ko"));

            // A second kernel can reuse both shared images. Changed contents
            // must fail before replacing any boot files.
            opts.output = out.join("second.img");
            layers.fallback_output = None;
            build_images(&opts, &layers).unwrap();
            assert_eq!(contents(&[&common, &opts.output, &firmware]), normal);
            opts.config.debug = !opts.config.debug;
            assert_eq!(
                build_images(&opts, &layers).unwrap_err().kind(),
                io::ErrorKind::AlreadyExists
            );
            assert_eq!(contents(&[&common, &opts.output, &firmware]), normal);
            layers.common_output = Some(opts.output.clone());
            assert_eq!(
                build_images(&opts, &layers).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            opts.config.universal = true;
            assert!(
                build_images(
                    &opts,
                    &Layers {
                        fallback_output: Some(fallback),
                        ..Default::default()
                    }
                )
                .unwrap_err()
                .to_string()
                .contains("universal")
            );
        }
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

        for (comp, comp_level) in [
            (Compression::None, None),
            (Compression::Gzip, None),
            (Compression::Gzip, Some(9)),
            (Compression::Zstd, None),
            (Compression::Zstd, Some(19)),
        ] {
            let level_tag = comp_level.map_or_else(|| "default".to_string(), |l| l.to_string());
            let out = dir.join(format!("initrd.{comp}.{level_tag}.img"));
            let opts = BuildOptions {
                output: out.clone(),
                init_bin: init_bin.clone(),
                kernel: None,
                modules_dir: Some(mod_dir.clone()),
                firmware_dir: None,
                config: GeneratorConfig {
                    compression: comp,
                    compression_level: comp_level,
                    universal: true,
                    init_bin: None,
                    modules: vec![],
                    modules_force_load: vec!["nvme".into()],
                    mount_timeout_secs: 15,
                    extra_files: vec![
                        format!("{}:etc/hello.txt", extra_src.display()),
                        format!("{}:/etc/hello.txt", dir.join("missing").display()),
                    ],
                    debug: true,
                    ..GeneratorConfig::default()
                },
            };

            let stats = build_image(&opts).unwrap();
            assert_eq!(stats.module_count, 3);

            let report = inspect_image(&out, true).unwrap();
            let summary = inspect_image(&out, false).unwrap();
            assert!(summary.entries.is_empty());
            assert_eq!(summary.entry_count, report.entries.len());
            assert_eq!(stats.entry_count, summary.entry_count);
            assert_eq!(summary.module_count, stats.module_count);
            assert_eq!(report.compression, comp);
            let original = fs::read(&out).unwrap();
            let mut broken = opts.clone();
            broken
                .config
                .extra_files
                .push(format!("{}:missing", dir.join("missing").display()));
            let files = fs::read_dir(&dir).unwrap().count();
            assert_eq!(
                build_image(&broken).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(fs::read_dir(&dir).unwrap().count(), files);
            assert_eq!(fs::read(&out).unwrap(), original);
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
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                universal: true,
                ..GeneratorConfig::default()
            },
        })
        .unwrap();
        let report_no_net = inspect_image(&out_no_net, true).unwrap();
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
            firmware_dir: None,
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
                    ..SshConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();
        let report_ssh = inspect_image(&out_ssh, true).unwrap();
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
    fn build_includes_verity_modules_and_config() {
        use rooster_common::config::VerityConfig;

        let dir = make_temp_dir("verity_config");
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

        let out = dir.join("verity.img");
        build_image(&BuildOptions {
            output: out.clone(),
            init_bin,
            kernel: None,
            modules_dir: Some(mod_dir),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                universal: false,
                verity: VerityConfig {
                    enable: true,
                    name: "verity_root".to_string(),
                    ..VerityConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();

        let report = inspect_image(&out, true).unwrap();
        let cfg = report.init_config.unwrap();
        assert!(cfg.verity.enable);
        assert_eq!(cfg.verity.name, "verity_root");

        let names: Vec<&str> = report.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"usr/lib/modules/kernel/drivers/md/dm-verity.ko"));
        assert!(names.contains(&"usr/lib/modules/kernel/drivers/md/dm-mod.ko"));
        assert!(names.contains(&"usr/lib/modules/kernel/drivers/md/dm-bufio.ko"));
        assert!(names.contains(&"usr/lib/modules/kernel/crypto/sha256_generic.ko"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_bundles_verity_sig_files_and_preserves_inline_specs() {
        use rooster_common::config::VerityConfig;

        let dir = make_temp_dir("verity_sig");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(&mod_dir).unwrap();
        fs::write(mod_dir.join("modules.dep"), "").unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"ELF\0ROOSTER_INIT_FEATURES:verity;\0").unwrap();

        let sig_root = dir.join("root.p7s");
        fs::write(&sig_root, b"PKCS7_ROOT_DER").unwrap();

        let out = dir.join("verity_sig.img");
        build_image(&BuildOptions {
            output: out.clone(),
            init_bin: init_bin.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                universal: false,
                verity: VerityConfig {
                    enable: true,
                    root_hash_sig: Some(sig_root.to_string_lossy().into_owned()),
                    ..VerityConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();

        let report = inspect_image(&out, true).unwrap();
        let cfg = report.init_config.unwrap();
        assert_eq!(
            cfg.verity.root_hash_sig.as_deref(),
            Some("/etc/rooster/verity_root.p7s")
        );

        let names: Vec<&str> = report.entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"etc/rooster/verity_root.p7s"));

        let out_inline = dir.join("verity_sig_inline.img");
        build_image(&BuildOptions {
            output: out_inline.clone(),
            init_bin,
            kernel: None,
            modules_dir: Some(mod_dir),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                universal: false,
                verity: VerityConfig {
                    enable: true,
                    root_hash_sig: Some("base64:AQIDBA==".to_string()),
                    ..VerityConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();
        let inline_report = inspect_image(&out_inline, true).unwrap();
        assert_eq!(
            inline_report
                .init_config
                .unwrap()
                .verity
                .root_hash_sig
                .as_deref(),
            Some("base64:AQIDBA==")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_validates_embedded_init_features() {
        use rooster_common::config::{NetworkConfig, SshConfig, VerityConfig};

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
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                ..GeneratorConfig::default()
            },
        })
        .unwrap();
        let basic_report = inspect_image(&basic_out, true).unwrap();
        assert_eq!(basic_report.init_features, Some(Vec::new()));

        let err_net = build_image(&BuildOptions {
            output: dir.join("fail_net.img"),
            init_bin: minimal_init.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            firmware_dir: None,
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
            firmware_dir: None,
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
            firmware_dir: None,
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

        let err_lvm = build_image(&BuildOptions {
            output: dir.join("fail_lvm.img"),
            init_bin: minimal_init.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                features: rooster_common::config::FeaturesConfig {
                    lvm: true,
                    ..rooster_common::config::FeaturesConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap_err();
        assert_eq!(err_lvm.kind(), io::ErrorKind::InvalidInput);
        assert!(err_lvm.to_string().contains("lvm"));

        let err_mdraid = build_image(&BuildOptions {
            output: dir.join("fail_mdraid.img"),
            init_bin: minimal_init.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                features: rooster_common::config::FeaturesConfig {
                    mdraid: true,
                    ..rooster_common::config::FeaturesConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap_err();
        assert_eq!(err_mdraid.kind(), io::ErrorKind::InvalidInput);
        assert!(err_mdraid.to_string().contains("mdraid"));

        let clevis_err = build_image(&BuildOptions {
            output: dir.join("fail_clevis.img"),
            init_bin: minimal_init,
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                features: rooster_common::config::FeaturesConfig {
                    clevis: true,
                    ..rooster_common::config::FeaturesConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap_err();
        assert_eq!(clevis_err.kind(), io::ErrorKind::InvalidInput);
        assert!(clevis_err.to_string().contains("clevis"));
        assert!(clevis_err.to_string().contains("net"));

        let full_init = dir.join("rooster-init-full");
        fs::write(
            &full_init,
            b"ELF\0ROOSTER_INIT_FEATURES:clevis,luks2,lvm,mdraid,net,ssh,verity;\0",
        )
        .unwrap();
        let full_out = dir.join("full.img");
        build_image(&BuildOptions {
            output: full_out.clone(),
            init_bin: full_init,
            kernel: None,
            modules_dir: Some(mod_dir),
            firmware_dir: None,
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
                features: rooster_common::config::FeaturesConfig {
                    clevis: true,
                    ..rooster_common::config::FeaturesConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();
        let full_report = inspect_image(&full_out, true).unwrap();
        assert_eq!(
            full_report.init_features,
            Some(vec![
                "clevis".to_string(),
                "luks2".to_string(),
                "lvm".to_string(),
                "mdraid".to_string(),
                "net".to_string(),
                "ssh".to_string(),
                "verity".to_string(),
            ])
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_decompresses_xz_bundles_firmware_and_storage_modules() {
        use rooster_common::config::FeaturesConfig;

        let dir = make_temp_dir("xz_fw_storage");
        let mod_dir = dir.join("mods");
        let fw_dir = dir.join("fw");
        fs::create_dir_all(mod_dir.join("kernel/drivers/md")).unwrap();
        fs::create_dir_all(fw_dir.join("test")).unwrap();

        // Build a synthetic ELF64 .ko with .modinfo firmware=test/fw.bin
        let mut shstrtab = vec![0u8];
        let shstr_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");
        let modinfo_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".modinfo\0");
        let modinfo = b"license=GPL\0firmware=test/fw.bin\0".to_vec();
        let s_off1 = 64u64;
        let s_off2 = s_off1 + shstrtab.len() as u64;
        let shoff = s_off2 + modinfo.len() as u64;
        let mut elf_ko = vec![0u8; shoff as usize + 3 * 64];
        elf_ko[0..4].copy_from_slice(b"\x7fELF");
        elf_ko[4] = 2;
        elf_ko[5] = 1;
        elf_ko[6] = 1;
        elf_ko[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        elf_ko[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        elf_ko[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes());
        elf_ko[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes());
        elf_ko[s_off1 as usize..s_off2 as usize].copy_from_slice(&shstrtab);
        elf_ko[s_off2 as usize..shoff as usize].copy_from_slice(&modinfo);
        let s1 = shoff as usize + 64;
        elf_ko[s1..s1 + 4].copy_from_slice(&shstr_off.to_le_bytes());
        elf_ko[s1 + 4..s1 + 8].copy_from_slice(&3u32.to_le_bytes());
        elf_ko[s1 + 24..s1 + 32].copy_from_slice(&s_off1.to_le_bytes());
        elf_ko[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
        let s2 = shoff as usize + 128;
        elf_ko[s2..s2 + 4].copy_from_slice(&modinfo_name_off.to_le_bytes());
        elf_ko[s2 + 4..s2 + 8].copy_from_slice(&1u32.to_le_bytes());
        elf_ko[s2 + 24..s2 + 32].copy_from_slice(&s_off2.to_le_bytes());
        elf_ko[s2 + 32..s2 + 40].copy_from_slice(&(modinfo.len() as u64).to_le_bytes());

        // Compress dm-mod.ko with xz if available, otherwise test plain and skip xz check
        let raw_ko_path = dir.join("dm-mod.ko");
        fs::write(&raw_ko_path, &elf_ko).unwrap();
        let xz_out = Command::new("xz")
            .args(["-zc", "--"])
            .arg(&raw_ko_path)
            .output()
            .unwrap();
        assert!(xz_out.status.success());
        fs::write(
            mod_dir.join("kernel/drivers/md/dm-mod.ko.xz"),
            &xz_out.stdout,
        )
        .unwrap();

        fs::write(mod_dir.join("kernel/drivers/md/md-mod.ko"), b"ELF_MD_MOD").unwrap();
        fs::write(mod_dir.join("kernel/drivers/md/raid1.ko"), b"ELF_RAID1").unwrap();

        fs::write(
            mod_dir.join("modules.dep"),
            "\
kernel/drivers/md/dm-mod.ko.xz:
kernel/drivers/md/md-mod.ko:
kernel/drivers/md/raid1.ko: kernel/drivers/md/md-mod.ko
",
        )
        .unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        // Firmware file compressed with zstd
        let fw_zst = zstd::stream::encode_all(&b"FIRMWARE_BLOB"[..], 1).unwrap();
        fs::write(fw_dir.join("test/fw.bin.zst"), fw_zst).unwrap();

        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"ELF\0ROOSTER_INIT_FEATURES:lvm,mdraid;\0").unwrap();

        let out = dir.join("storage.img");
        let stats = build_image(&BuildOptions {
            output: out.clone(),
            init_bin,
            kernel: None,
            modules_dir: Some(mod_dir),
            firmware_dir: Some(fw_dir),
            config: GeneratorConfig {
                compression: Compression::None,
                bundle_firmware: true,
                features: FeaturesConfig {
                    lvm: true,
                    mdraid: true,
                    ..FeaturesConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();

        assert_eq!(stats.firmware_count, 1);
        let report = inspect_image(&out, true).unwrap();
        let entries = archive_entries(&out);
        let entry_map: std::collections::HashMap<&str, &[u8]> = entries
            .iter()
            .map(|e| (e.name.as_str(), e.data.as_slice()))
            .collect();

        assert_eq!(
            entry_map
                .get("usr/lib/modules/kernel/drivers/md/dm-mod.ko")
                .copied(),
            Some(elf_ko.as_slice())
        );
        assert!(entry_map.contains_key("usr/lib/modules/kernel/drivers/md/md-mod.ko"));
        assert!(entry_map.contains_key("usr/lib/modules/kernel/drivers/md/raid1.ko"));
        assert_eq!(
            entry_map.get("lib/firmware/test/fw.bin").copied(),
            Some(&b"FIRMWARE_BLOB"[..])
        );

        let cfg = report.init_config.unwrap();
        assert!(cfg.features.lvm);
        assert!(cfg.features.mdraid);

        let _ = fs::remove_dir_all(&dir);
    }

    fn write_test_image(path: &Path, raw_cpio: &[u8], comp: Compression) {
        match comp {
            Compression::None => fs::write(path, raw_cpio).unwrap(),
            Compression::Gzip => {
                let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::fast());
                enc.write_all(raw_cpio).unwrap();
                fs::write(path, enc.finish().unwrap()).unwrap();
            }
            Compression::Zstd => {
                let encoded = zstd::stream::encode_all(raw_cpio, 1).unwrap();
                fs::write(path, encoded).unwrap();
            }
        }
    }

    #[test]
    fn cat_reads_files_and_follows_symlinks_across_compressions() {
        let dir = make_temp_dir("cat_test");
        let mut raw_cpio = Vec::new();
        {
            let mut w = CpioWriter::new(&mut raw_cpio);
            w.add_dir("etc", 0o755).unwrap();
            w.add_dir("bin", 0o755).unwrap();
            w.add_dir("sub", 0o755).unwrap();
            w.add_file("etc/conf", 0o644, b"first").unwrap();
            w.add_file("etc/conf", 0o644, b"second\x00\xff").unwrap();
            w.add_symlink("bin/abs_link", "/etc/conf").unwrap();
            w.add_symlink("bin/chain", "abs_link").unwrap();
            w.add_symlink("bin/shadow", "abs_link").unwrap();
            w.add_file("bin/shadow", 0o644, b"replacement").unwrap();
            w.add_symlink("bin/alias", "shadow").unwrap();
            w.add_symlink("sub/rel_link", "../etc/conf").unwrap();
            w.add_symlink("sub/broken", "../etc/missing").unwrap();
            w.add_symlink("sub/loop_a", "loop_b").unwrap();
            w.add_symlink("sub/loop_b", "loop_a").unwrap();
            w.finish().unwrap();
        }

        for comp in [Compression::None, Compression::Gzip, Compression::Zstd] {
            let img = dir.join(format!("initrd.{comp}.img"));
            write_test_image(&img, &raw_cpio, comp);

            assert_eq!(
                read_image_file(&img, "etc/conf").unwrap(),
                b"second\x00\xff"
            );
            assert_eq!(
                read_image_file(&img, "/etc/conf").unwrap(),
                b"second\x00\xff"
            );
            assert_eq!(
                read_image_file(&img, "./etc/conf").unwrap(),
                b"second\x00\xff"
            );
            assert_eq!(read_image_file(&img, "bin/alias").unwrap(), b"replacement");
            assert_eq!(
                read_image_file(&img, "bin/chain").unwrap(),
                b"second\x00\xff"
            );
            assert_eq!(
                inspect_image(&img, true)
                    .unwrap()
                    .entries
                    .iter()
                    .find(|e| e.name == "bin/shadow" && !e.is_symlink())
                    .unwrap()
                    .size,
                11
            );
            assert_eq!(
                read_image_file(&img, "bin/abs_link").unwrap(),
                b"second\x00\xff"
            );
            assert_eq!(
                read_image_file(&img, "sub/rel_link").unwrap(),
                b"second\x00\xff"
            );

            assert_eq!(
                read_image_file(&img, "etc").unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                read_image_file(&img, "nope").unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(
                read_image_file(&img, "sub/broken").unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(
                read_image_file(&img, "sub/loop_a").unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(
                read_image_file(&img, "../etc/conf").unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_unpacks_full_image_and_preserves_modes_and_symlinks() {
        let dir = make_temp_dir("extract_full");
        let mut raw_cpio = Vec::new();
        {
            let mut w = CpioWriter::new(&mut raw_cpio);
            w.add_dir("ro_dir", 0o555).unwrap();
            w.add_file("ro_dir/inner.txt", 0o644, b"inside ro").unwrap();
            w.add_file("init", 0o755, b"INIT_BIN").unwrap();
            w.add_file("etc/secret", 0o600, b"topsecret").unwrap();
            w.add_symlink("bin/sh", "/init").unwrap();
            w.finish().unwrap();
        }

        let img = dir.join("initrd.zst");
        write_test_image(&img, &raw_cpio, Compression::Zstd);

        let dest = dir.join("unpacked");
        let stats = extract_image(
            &img,
            &ExtractOptions {
                dest: dest.clone(),
                paths: Vec::new(),
                force: false,
                verbose: false,
            },
        )
        .unwrap();

        assert_eq!(
            stats,
            ExtractStats {
                entries: 5,
                files: 3,
                dirs: 1,
                symlinks: 1,
                skipped: 0,
            }
        );

        assert_eq!(
            fs::read(dest.join("ro_dir/inner.txt")).unwrap(),
            b"inside ro"
        );
        assert_eq!(fs::read(dest.join("init")).unwrap(), b"INIT_BIN");
        assert_eq!(fs::read(dest.join("etc/secret")).unwrap(), b"topsecret");
        assert_eq!(
            fs::read_link(dest.join("bin/sh")).unwrap(),
            Path::new("/init")
        );

        assert_eq!(
            fs::metadata(dest.join("ro_dir"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
        assert_eq!(
            fs::metadata(dest.join("init"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(dest.join("etc/secret"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let err = extract_image(
            &img,
            &ExtractOptions {
                dest: dest.clone(),
                paths: Vec::new(),
                force: false,
                verbose: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);

        let stats_force = extract_image(
            &img,
            &ExtractOptions {
                dest: dest.clone(),
                paths: Vec::new(),
                force: true,
                verbose: false,
            },
        )
        .unwrap();
        assert_eq!(stats_force, stats);

        let _ = fs::set_permissions(dest.join("ro_dir"), fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_filters_specific_files_and_directories() {
        let dir = make_temp_dir("extract_filter");
        let mut raw_cpio = Vec::new();
        {
            let mut w = CpioWriter::new(&mut raw_cpio);
            w.add_file("etc/a.conf", 0o644, b"aaa").unwrap();
            w.add_file("etc/b.conf", 0o644, b"bbb").unwrap();
            w.add_file("usr/lib/foo.ko", 0o644, b"ELF_FOO").unwrap();
            w.add_file("var/log/x.log", 0o644, b"log").unwrap();
            w.finish().unwrap();
        }

        let img = dir.join("initrd.gz");
        write_test_image(&img, &raw_cpio, Compression::Gzip);

        let dest = dir.join("filtered");
        let stats = extract_image(
            &img,
            &ExtractOptions {
                dest: dest.clone(),
                paths: vec!["/etc/a.conf".into(), "usr".into()],
                force: false,
                verbose: false,
            },
        )
        .unwrap();

        assert_eq!(stats.files, 2);
        assert_eq!(fs::read(dest.join("etc/a.conf")).unwrap(), b"aaa");
        assert_eq!(fs::read(dest.join("usr/lib/foo.ko")).unwrap(), b"ELF_FOO");
        assert!(!dest.join("etc/b.conf").exists());
        assert!(!dest.join("var/log/x.log").exists());

        let err = extract_image(
            &img,
            &ExtractOptions {
                dest: dir.join("missing_filter"),
                paths: vec!["does/not/exist".into()],
                force: false,
                verbose: false,
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inspect_and_extract_reject_incomplete_images() {
        let tmp = tempfile::tempdir().unwrap();
        let mut writer = CpioWriter::new(Vec::new());
        writer.add_file("first", 0o644, b"data").unwrap();
        let boundary = writer.bytes_written();
        writer.add_file("second", 0o644, b"more").unwrap();
        let end = writer.bytes_written();
        let (raw, _) = writer.finish().unwrap();
        let image = tmp.path().join("bad.img");
        let opts = ExtractOptions {
            dest: tmp.path().join("dest"),
            paths: vec!["first".into()],
            force: true,
            verbose: false,
        };
        for comp in [Compression::None, Compression::Gzip, Compression::Zstd] {
            for cut in [boundary + 5, end - 1] {
                write_test_image(&image, &raw[..cut], comp);
                assert!(inspect_image(&image, false).is_err());
                assert!(extract_image(&image, &opts).is_err());
            }
            if comp != Compression::None {
                write_test_image(&image, &raw, comp);
                let size = image.metadata().unwrap().len();
                File::options()
                    .write(true)
                    .open(&image)
                    .unwrap()
                    .set_len(size - 1)
                    .unwrap();
                assert!(inspect_image(&image, false).is_err());
                assert!(extract_image(&image, &opts).is_err());
            }
        }
    }

    #[test]
    fn extract_removes_truncated_file() {
        let dir = make_temp_dir("extract_short");
        let image = dir.join("short.cpio");
        let opts = ExtractOptions {
            dest: dir.join("dest"),
            paths: Vec::new(),
            force: false,
            verbose: false,
        };
        for size in [4, 128 * 1024 + 4] {
            let mut raw = Vec::new();
            let mut writer = CpioWriter::new(&mut raw);
            writer.add_file("data", 0o644, &vec![0; size]).unwrap();
            raw.pop();
            fs::write(&image, raw).unwrap();
            let err = extract_image(&image, &opts).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert!(!opts.dest.join("data").exists());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_rejects_path_traversal_and_symlink_escape() {
        let dir = make_temp_dir("extract_escape");

        let mut traversal_cpio = Vec::new();
        {
            let mut w = CpioWriter::new(&mut traversal_cpio);
            w.add_file("../escape.txt", 0o644, b"bad").unwrap();
            w.finish().unwrap();
        }
        let img1 = dir.join("traversal.img");
        write_test_image(&img1, &traversal_cpio, Compression::None);

        let dest1 = dir.join("dest1");
        let err1 = extract_image(
            &img1,
            &ExtractOptions {
                dest: dest1,
                paths: Vec::new(),
                force: false,
                verbose: false,
            },
        )
        .unwrap_err();
        assert_eq!(err1.kind(), io::ErrorKind::InvalidData);
        assert!(!dir.join("escape.txt").exists());

        let outside_dir = dir.join("outside");
        fs::create_dir_all(&outside_dir).unwrap();
        let mut symlink_escape_cpio = Vec::new();
        {
            let mut w = CpioWriter::new(&mut symlink_escape_cpio);
            w.add_symlink("escape", outside_dir.to_str().unwrap())
                .unwrap();
            w.add_file("escape/pwned.txt", 0o644, b"bad").unwrap();
            w.finish().unwrap();
        }
        let img2 = dir.join("symlink_escape.img");
        write_test_image(&img2, &symlink_escape_cpio, Compression::None);

        let dest2 = dir.join("dest2");
        let err2 = extract_image(
            &img2,
            &ExtractOptions {
                dest: dest2,
                paths: Vec::new(),
                force: false,
                verbose: false,
            },
        )
        .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        assert!(!outside_dir.join("pwned.txt").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ssh_key_deprecation_warnings_cover_256bit_only() {
        let auth_warnings = check_ssh_authorized_keys_warnings(
            b"# comment\n\
              no-port-forwarding,command=\"ssh-ed25519\" ecdsa-sha2-nistp384 AAAA good@host\n\
              ssh-ed25519 AAAABBBB ed@host\n\
              ecdsa-sha2-nistp256 AAAACCCC ec256@host\n",
        );
        assert_eq!(auth_warnings.len(), 2);
        assert!(auth_warnings[0].contains("line 3"));
        assert!(auth_warnings[0].contains("ssh-ed25519"));
        assert!(auth_warnings[1].contains("line 4"));
        assert!(auth_warnings[1].contains("ecdsa-sha2-nistp256"));

        let build_openssh_pem = |key_type: &str| -> Vec<u8> {
            let mut raw = Vec::new();
            raw.extend_from_slice(b"openssh-key-v1\0");
            let push_str = |buf: &mut Vec<u8>, s: &[u8]| {
                buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
                buf.extend_from_slice(s);
            };
            push_str(&mut raw, b"none");
            push_str(&mut raw, b"none");
            push_str(&mut raw, b"");
            raw.extend_from_slice(&1u32.to_be_bytes());
            let mut pub_blob = Vec::new();
            push_str(&mut pub_blob, key_type.as_bytes());
            push_str(&mut raw, &pub_blob);

            const B64: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut b64 = String::new();
            for chunk in raw.chunks(3) {
                let b0 = chunk[0] as usize;
                let b1 = *chunk.get(1).unwrap_or(&0) as usize;
                let b2 = *chunk.get(2).unwrap_or(&0) as usize;
                let n = (b0 << 16) | (b1 << 8) | b2;
                b64.push(B64[(n >> 18) & 63] as char);
                b64.push(B64[(n >> 12) & 63] as char);
                b64.push(if chunk.len() > 1 {
                    B64[(n >> 6) & 63] as char
                } else {
                    '='
                });
                b64.push(if chunk.len() > 2 {
                    B64[n & 63] as char
                } else {
                    '='
                });
            }
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{b64}\n-----END OPENSSH PRIVATE KEY-----\n"
            )
            .into_bytes()
        };

        assert!(
            check_ssh_host_key_warning(&build_openssh_pem("ssh-ed25519"))
                .unwrap()
                .contains("ssh-ed25519")
        );
        assert!(
            check_ssh_host_key_warning(&build_openssh_pem("ecdsa-sha2-nistp256"))
                .unwrap()
                .contains("ecdsa-sha2-nistp256")
        );
        assert!(check_ssh_host_key_warning(&build_openssh_pem("ecdsa-sha2-nistp384")).is_none());
    }

    #[test]
    fn build_bundles_busybox_and_applets_for_emergency_shell() {
        use rooster_common::config::EmergencyShellConfig;

        let dir = make_temp_dir("emergency_shell_build");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(&mod_dir).unwrap();
        fs::write(mod_dir.join("modules.dep"), "").unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"ELF\0ROOSTER_INIT_FEATURES:;\0").unwrap();

        let fake_busybox = dir.join("busybox");
        fs::write(
            &fake_busybox,
            "#!/bin/sh\nif [ \"$1\" = \"--list\" ]; then\n  printf 'sh\\nls\\nmount\\ninit\\nbusybox\\n'\nfi\n",
        )
        .unwrap();
        fs::set_permissions(&fake_busybox, fs::Permissions::from_mode(0o755)).unwrap();

        let out = dir.join("emergency.img");
        build_image(&BuildOptions {
            output: out.clone(),
            init_bin: init_bin.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                emergency_shell: Some(EmergencyShellConfig {
                    enable: true,
                    busybox: Some(fake_busybox.to_string_lossy().into_owned()),
                }),
                ..GeneratorConfig::default()
            },
        })
        .unwrap();

        let report = inspect_image(&out, true).unwrap();
        let entries = archive_entries(&out);
        let entry_map: std::collections::HashMap<&str, &CpioEntry> =
            entries.iter().map(|e| (e.name.as_str(), e)).collect();

        let bb_entry = entry_map.get("bin/busybox").unwrap();
        assert!(bb_entry.is_file());
        assert_eq!(bb_entry.mode & 0o777, 0o755);

        for applet in ["sh", "ls", "mount"] {
            let link_name = format!("bin/{applet}");
            let link = entry_map.get(link_name.as_str()).unwrap();
            assert!(link.is_symlink());
            assert_eq!(link.data, b"busybox");
        }
        assert!(!entry_map.contains_key("bin/init"));

        let cfg = report.init_config.unwrap();
        assert!(cfg.emergency_shell_enabled());
        assert_eq!(
            cfg.emergency_shell
                .as_ref()
                .and_then(|e| e.busybox.as_deref()),
            Some("/bin/busybox")
        );

        // Non-executable stub still bundles bin/busybox and bin/sh -> busybox.
        let stub_busybox = dir.join("busybox_stub");
        fs::write(&stub_busybox, b"STUB_BUSYBOX").unwrap();
        let out_stub = dir.join("emergency_stub.img");
        build_image(&BuildOptions {
            output: out_stub.clone(),
            init_bin: init_bin.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                emergency_shell: Some(EmergencyShellConfig {
                    enable: true,
                    busybox: Some(stub_busybox.to_string_lossy().into_owned()),
                }),
                ..GeneratorConfig::default()
            },
        })
        .unwrap();
        let stub_report = archive_entries(&out_stub);
        assert!(
            stub_report
                .iter()
                .any(|e| e.name == "bin/busybox" && e.is_file())
        );
        assert!(
            stub_report
                .iter()
                .any(|e| e.name == "bin/sh" && e.is_symlink() && e.data == b"busybox")
        );

        // Missing configured busybox returns NotFound.
        let missing_err = build_image(&BuildOptions {
            output: dir.join("missing.img"),
            init_bin,
            kernel: None,
            modules_dir: Some(mod_dir),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                emergency_shell: Some(EmergencyShellConfig {
                    enable: true,
                    busybox: Some(dir.join("does_not_exist").to_string_lossy().into_owned()),
                }),
                ..GeneratorConfig::default()
            },
        })
        .unwrap_err();
        assert_eq!(missing_err.kind(), io::ErrorKind::NotFound);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parallel_module_decompression_preserves_order_and_contents_across_compressions() {
        let dir = make_temp_dir("parallel_mods");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(mod_dir.join("kernel/drivers/block")).unwrap();

        let mut dep_lines = String::new();
        let mut expected = Vec::new();
        for i in 0..10usize {
            let name = format!("m{i:02}");
            let payload = format!("ELF_MODULE_{i:02}_PAYLOAD_{}", "x".repeat(64 * (i + 1)));
            let dst_rel = format!("kernel/drivers/block/{name}.ko");
            let src_rel = match i % 3 {
                0 => {
                    fs::write(mod_dir.join(&dst_rel), payload.as_bytes()).unwrap();
                    dst_rel.clone()
                }
                1 => {
                    let rel = format!("{dst_rel}.gz");
                    let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
                    gz.write_all(payload.as_bytes()).unwrap();
                    fs::write(mod_dir.join(&rel), gz.finish().unwrap()).unwrap();
                    rel
                }
                _ => {
                    let rel = format!("{dst_rel}.zst");
                    let zst = zstd::stream::encode_all(payload.as_bytes(), 1).unwrap();
                    fs::write(mod_dir.join(&rel), zst).unwrap();
                    rel
                }
            };
            dep_lines.push_str(&format!("{src_rel}:\n"));
            expected.push((format!("usr/lib/modules/{dst_rel}"), payload.into_bytes()));
        }

        fs::write(mod_dir.join("modules.dep"), dep_lines).unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"MOCK_INIT_BINARY").unwrap();

        for comp in [Compression::None, Compression::Gzip, Compression::Zstd] {
            let out = dir.join(format!("parallel.{comp}.img"));
            let stats = build_image(&BuildOptions {
                output: out.clone(),
                init_bin: init_bin.clone(),
                kernel: None,
                modules_dir: Some(mod_dir.clone()),
                firmware_dir: None,
                config: GeneratorConfig {
                    compression: comp,
                    universal: true,
                    ..GeneratorConfig::default()
                },
            })
            .unwrap();
            assert_eq!(stats.module_count, 10);

            let entries = archive_entries(&out);
            let mod_entries: Vec<(&str, &[u8])> = entries
                .iter()
                .filter(|e| e.name.starts_with("usr/lib/modules/kernel/drivers/block/"))
                .map(|e| (e.name.as_str(), e.data.as_slice()))
                .collect();

            assert_eq!(mod_entries.len(), expected.len());
            for ((actual_name, actual_data), (exp_name, exp_data)) in
                mod_entries.iter().zip(expected.iter())
            {
                assert_eq!(*actual_name, exp_name.as_str());
                assert_eq!(*actual_data, exp_data.as_slice());
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_bundles_extra_mounts_and_pre_switch_root_hooks() {
        let dir = make_temp_dir("mounts_and_hooks");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(mod_dir.join("kernel/fs/overlayfs")).unwrap();
        fs::write(
            mod_dir.join("kernel/fs/overlayfs/overlay.ko"),
            b"OVERLAY_KO_STUB",
        )
        .unwrap();
        fs::write(
            mod_dir.join("modules.dep"),
            "kernel/fs/overlayfs/overlay.ko:\n",
        )
        .unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"MOCK_INIT_BINARY").unwrap();

        let hook_a = dir.join("mount-etc-overlay");
        fs::write(&hook_a, b"#!/bin/sh\necho hook_a\n").unwrap();
        let hook_b_dir = dir.join("other");
        fs::create_dir_all(&hook_b_dir).unwrap();
        let hook_b = hook_b_dir.join("mount-etc-overlay");
        fs::write(&hook_b, b"#!/bin/sh\necho hook_b\n").unwrap();

        let out = dir.join("mounts_hooks.img");
        build_image(&BuildOptions {
            output: out.clone(),
            init_bin,
            kernel: None,
            modules_dir: Some(mod_dir),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                mounts: vec![rooster_common::config::MountConfig {
                    source: "gpt-auto:var".to_string(),
                    target: "/var".to_string(),
                    fstype: Some("overlay".to_string()),
                    options: vec!["noatime".to_string()],
                    required: true,
                }],
                pre_switch_root_hooks: vec![
                    PreSwitchRootHookSpec::Shorthand(hook_a.to_string_lossy().into_owned()),
                    PreSwitchRootHookSpec::Shorthand(hook_b.to_string_lossy().into_owned()),
                    PreSwitchRootHookSpec::Shorthand(
                        "initramfs:/usr/local/bin/in-image-hook".to_string(),
                    ),
                ],
                ..GeneratorConfig::default()
            },
        })
        .unwrap();

        let report = inspect_image(&out, true).unwrap();
        let hook_entry_a = report
            .entries
            .iter()
            .find(|e| e.name == "usr/lib/rooster/hooks/mount-etc-overlay")
            .expect("primary hook bundled");
        assert_eq!(hook_entry_a.mode & 0o777, 0o755);
        assert_eq!(
            read_image_file(&out, &hook_entry_a.name).unwrap(),
            b"#!/bin/sh\necho hook_a\n"
        );

        let hook_entry_b = report
            .entries
            .iter()
            .find(|e| e.name == "usr/lib/rooster/hooks/1-mount-etc-overlay")
            .expect("duplicate basename hook deduplicated");
        assert_eq!(hook_entry_b.mode & 0o777, 0o755);
        assert_eq!(
            read_image_file(&out, &hook_entry_b.name).unwrap(),
            b"#!/bin/sh\necho hook_b\n"
        );

        assert!(
            report
                .entries
                .iter()
                .any(|e| e.name == "usr/lib/modules/kernel/fs/overlayfs/overlay.ko"),
            "mount fstype module should be bundled"
        );

        let init_cfg = report.init_config.expect("init config present");
        assert_eq!(init_cfg.mounts.len(), 1);
        assert_eq!(init_cfg.mounts[0].source, "gpt-auto:var");
        assert_eq!(init_cfg.mounts[0].target, "/var");
        assert_eq!(
            init_cfg.pre_switch_root_hooks,
            vec![
                InitHook::Path("/usr/lib/rooster/hooks/mount-etc-overlay".to_string()),
                InitHook::Path("/usr/lib/rooster/hooks/1-mount-etc-overlay".to_string()),
                InitHook::Path("/usr/local/bin/in-image-hook".to_string()),
            ]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_expands_builtin_hooks_supports_overrides_disables_and_validates() {
        use rooster_common::config::{
            ExecHookConfig, MountHookConfig, MountOptions, TmpfilesHookConfig,
        };

        let dir = make_temp_dir("builtin_hooks_override");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(mod_dir.join("kernel/fs/overlayfs")).unwrap();
        fs::write(
            mod_dir.join("kernel/fs/overlayfs/overlay.ko"),
            b"OVERLAY_KO_STUB",
        )
        .unwrap();
        fs::write(
            mod_dir.join("modules.dep"),
            "kernel/fs/overlayfs/overlay.ko:\n",
        )
        .unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"MOCK_INIT_BINARY").unwrap();

        let custom_hook = dir.join("custom-etc");
        fs::write(&custom_hook, b"#!/bin/sh\necho custom\n").unwrap();

        // Mixed shorthand and structured hooks.
        let pkl_cfg = parse_pkl(
            r#"
compression = "none"
pre_switch_root_hooks = List(
  "builtin:etc-overlay",
  new Dynamic {
    name = "var-tmpfiles"
    action = "tmpfiles"
    when_mounted = "/var"
    entries = List("d /var/lib/ssh 0700 - - -", "f /var/lib/iota/machine-id 0444 - - - %random_uuid_hex")
  },
  new Dynamic {
    name = "relabel"
    action = "exec"
    chroot = true
    program = "/usr/sbin/setfiles"
    args = List("-m", "/var")
    marker_file = "/var/.selinux-labeled"
  },
  new Dynamic {
    name = "bind-credstore"
    action = "mount"
    what = "/var/lib/credstore.encrypted"
    where = "/etc/credstore.encrypted"
    type = "bind"
    options = "bind"
    when_mounted = "/var"
  }
)
"#,
        );
        let out_builtin = dir.join("builtin.img");
        build_image(&BuildOptions {
            output: out_builtin.clone(),
            init_bin: init_bin.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            firmware_dir: None,
            config: pkl_cfg.clone(),
        })
        .unwrap();

        let report_builtin = inspect_image(&out_builtin, true).unwrap();
        assert!(
            report_builtin
                .entries
                .iter()
                .any(|e| e.name == "usr/lib/modules/kernel/fs/overlayfs/overlay.ko"),
            "builtin:etc-overlay should auto-bundle overlay.ko"
        );
        let init_cfg = report_builtin.init_config.unwrap();
        assert_eq!(init_cfg.pre_switch_root_hooks.len(), 4);
        assert_eq!(
            init_cfg.pre_switch_root_hooks[0],
            InitHook::Structured(StructuredHookSpec {
                name: Some("etc-overlay".to_string()),
                action: HookActionSpec::Mount(MountHookConfig {
                    what: "overlay".to_string(),
                    where_path: "/etc".to_string(),
                    fs_type: Some("overlay".to_string()),
                    options: Some(MountOptions::Single("mode=0755,size=64m".to_string())),
                    ..MountHookConfig::default()
                }),
            })
        );
        assert_eq!(
            init_cfg.pre_switch_root_hooks[2],
            InitHook::Structured(StructuredHookSpec {
                name: Some("relabel".to_string()),
                action: HookActionSpec::Exec(ExecHookConfig {
                    program: "/usr/sbin/setfiles".to_string(),
                    args: vec!["-m".to_string(), "/var".to_string()],
                    chroot: true,
                    marker_file: Some("/var/.selinux-labeled".to_string()),
                    ..ExecHookConfig::default()
                }),
            })
        );

        // 2. Override etc-overlay in place and disable relabel.
        let mut overridden_cfg = pkl_cfg.clone();
        overridden_cfg.override_hooks = vec![format!("etc-overlay={}", custom_hook.display())];
        overridden_cfg.disable_hooks = vec!["relabel".to_string()];

        let out_override = dir.join("override.img");
        build_image(&BuildOptions {
            output: out_override.clone(),
            init_bin: init_bin.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            firmware_dir: None,
            config: overridden_cfg,
        })
        .unwrap();

        let report_override = inspect_image(&out_override, true).unwrap();
        let bundled_custom = report_override
            .entries
            .iter()
            .find(|e| e.name == "usr/lib/rooster/hooks/custom-etc")
            .expect("overridden script should be bundled");
        assert_eq!(
            read_image_file(&out_override, &bundled_custom.name).unwrap(),
            b"#!/bin/sh\necho custom\n"
        );
        let override_init_cfg = report_override.init_config.unwrap();
        assert_eq!(override_init_cfg.pre_switch_root_hooks.len(), 3);
        assert_eq!(
            override_init_cfg.pre_switch_root_hooks[0],
            InitHook::Path("/usr/lib/rooster/hooks/custom-etc".to_string())
        );

        // 3. Unknown override/disable names fail build_image.
        let mut bad_override = pkl_cfg.clone();
        bad_override.override_hooks = vec!["missing=/bin/true".to_string()];
        assert!(
            build_image(&BuildOptions {
                output: dir.join("bad_override.img"),
                init_bin: init_bin.clone(),
                kernel: None,
                modules_dir: Some(mod_dir.clone()),
                firmware_dir: None,
                config: bad_override,
            })
            .is_err()
        );

        let mut bad_disable = pkl_cfg;
        bad_disable.disable_hooks = vec!["missing".to_string()];
        assert!(
            build_image(&BuildOptions {
                output: dir.join("bad_disable.img"),
                init_bin: init_bin.clone(),
                kernel: None,
                modules_dir: Some(mod_dir.clone()),
                firmware_dir: None,
                config: bad_disable,
            })
            .is_err()
        );

        // 4. Invalid tmpfiles entry fails build_image.
        let bad_tmpfiles_cfg = GeneratorConfig {
            compression: Compression::None,
            pre_switch_root_hooks: vec![PreSwitchRootHookSpec::Structured(StructuredHookSpec {
                name: Some("bad-tmpfiles".to_string()),
                action: HookActionSpec::Tmpfiles(TmpfilesHookConfig {
                    when_mounted: None,
                    entries: vec!["x /var/foo".to_string()],
                }),
            })],
            ..GeneratorConfig::default()
        };
        assert!(
            build_image(&BuildOptions {
                output: dir.join("bad_tmpfiles.img"),
                init_bin,
                kernel: None,
                modules_dir: Some(mod_dir),
                firmware_dir: None,
                config: bad_tmpfiles_cfg,
            })
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_passes_through_external_ssh_authorized_keys_and_merges_sources() {
        use rooster_common::config::SshConfig;

        let dir = make_temp_dir("ext_ssh_keys");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(mod_dir.join("kernel/fs/fat")).unwrap();
        fs::create_dir_all(mod_dir.join("kernel/fs/nls")).unwrap();
        fs::write(mod_dir.join("kernel/fs/fat/vfat.ko"), b"ELF_VFAT").unwrap();
        fs::write(mod_dir.join("kernel/fs/nls/nls_cp437.ko"), b"ELF_NLS").unwrap();
        fs::write(
            mod_dir.join("modules.dep"),
            "kernel/fs/fat/vfat.ko:\nkernel/fs/nls/nls_cp437.ko:\n",
        )
        .unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();

        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"MOCK_INIT_BINARY").unwrap();

        // 1. External-only spec (must not attempt host fs::read, and should bundle vfat/nls modules)
        let out_ext = dir.join("ext_only.img");
        build_image(&BuildOptions {
            output: out_ext.clone(),
            init_bin: init_bin.clone(),
            kernel: None,
            modules_dir: Some(mod_dir.clone()),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                ssh: SshConfig {
                    enable: true,
                    port: 2222,
                    authorized_keys: Some("gpt-auto:esp:/unlock/authorized_keys".to_string()),
                    ..SshConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();

        let report_ext = inspect_image(&out_ext, true).unwrap();
        assert!(
            !report_ext
                .entries
                .iter()
                .any(|e| e.name == "etc/rooster/authorized_keys")
        );
        assert!(
            report_ext
                .entries
                .iter()
                .any(|e| e.name == "usr/lib/modules/kernel/fs/fat/vfat.ko")
        );
        assert!(
            report_ext
                .entries
                .iter()
                .any(|e| e.name == "usr/lib/modules/kernel/fs/nls/nls_cp437.ko")
        );
        let cfg_ext = report_ext.init_config.unwrap();
        assert_eq!(
            cfg_ext.ssh.authorized_keys.as_deref(),
            Some("gpt-auto:esp:/unlock/authorized_keys")
        );
        assert!(cfg_ext.ssh.authorized_keys_files.is_empty());

        // 2. Host-bundled key + external fallback in authorized_keys_files
        let host_keys = dir.join("host_authorized_keys");
        fs::write(
            &host_keys,
            b"ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAA= test@host\n",
        )
        .unwrap();
        let out_combo = dir.join("combo.img");
        build_image(&BuildOptions {
            output: out_combo.clone(),
            init_bin,
            kernel: None,
            modules_dir: Some(mod_dir),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                ssh: SshConfig {
                    enable: true,
                    port: 2222,
                    authorized_keys: Some(host_keys.to_string_lossy().into_owned()),
                    authorized_keys_files: vec![
                        "PARTLABEL=esp:/unlock/authorized_keys".to_string(),
                    ],
                    ..SshConfig::default()
                },
                ..GeneratorConfig::default()
            },
        })
        .unwrap();

        let report_combo = inspect_image(&out_combo, true).unwrap();
        assert!(
            report_combo
                .entries
                .iter()
                .any(|e| e.name == "etc/rooster/authorized_keys")
        );
        let cfg_combo = report_combo.init_config.unwrap();
        assert_eq!(
            cfg_combo.ssh.authorized_keys.as_deref(),
            Some("/etc/rooster/authorized_keys")
        );
        assert_eq!(
            cfg_combo.ssh.authorized_keys_files,
            vec!["PARTLABEL=esp:/unlock/authorized_keys".to_string()]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    fn parse_pkl(text: &str) -> GeneratorConfig {
        let dir = make_temp_dir(&format!("pkl_{:?}", std::thread::current().id()));
        let file = dir.join("test.pkl");
        fs::write(&file, text).unwrap();
        let cfg = crate::config::test_file(file);
        fs::remove_dir_all(dir).unwrap();
        cfg
    }

    #[test]
    fn pkl_parses_features_and_presence_emergency_shell() {
        use rooster_common::config::EmergencyShellConfig;

        let empty_cfg: GeneratorConfig = parse_pkl("");
        assert!(!empty_cfg.features.lvm);
        assert!(!empty_cfg.features.mdraid);
        assert!(!empty_cfg.features.clevis);
        assert!(empty_cfg.emergency_shell.is_none());
        assert!(!empty_cfg.emergency_shell_enabled());

        let features_cfg: GeneratorConfig = parse_pkl(
            r#"
features = new Dynamic {
lvm = true
mdraid = true
clevis = true
}
"#,
        );
        assert!(features_cfg.features.lvm);
        assert!(features_cfg.features.mdraid);
        assert!(features_cfg.features.clevis);

        let bare_es_cfg: GeneratorConfig = parse_pkl("emergency_shell = new Dynamic {}");
        assert_eq!(
            bare_es_cfg.emergency_shell,
            Some(EmergencyShellConfig {
                enable: true,
                busybox: None,
            })
        );
        assert!(bare_es_cfg.emergency_shell_enabled());

        let custom_es_cfg: GeneratorConfig = parse_pkl(
            r#"
emergency_shell = new Dynamic {
busybox = "/usr/bin/busybox"
}
"#,
        );
        assert_eq!(
            custom_es_cfg.emergency_shell,
            Some(EmergencyShellConfig {
                enable: true,
                busybox: Some("/usr/bin/busybox".to_string()),
            })
        );
        assert!(custom_es_cfg.emergency_shell_enabled());

        let disabled_es_cfg: GeneratorConfig = parse_pkl(
            r#"
emergency_shell = new Dynamic {
enable = false
busybox = "/nonexistent/busybox"
}
"#,
        );
        assert!(!disabled_es_cfg.emergency_shell_enabled());

        // Disabled emergency_shell must not try to bundle busybox during build_image.
        let dir = make_temp_dir("pkl_disabled_es");
        let mod_dir = dir.join("mods");
        fs::create_dir_all(&mod_dir).unwrap();
        fs::write(mod_dir.join("modules.dep"), "").unwrap();
        fs::write(mod_dir.join("modules.alias"), "").unwrap();
        fs::write(mod_dir.join("modules.softdep"), "").unwrap();
        fs::write(mod_dir.join("modules.builtin"), "").unwrap();
        let init_bin = dir.join("rooster-init");
        fs::write(&init_bin, b"ELF\0").unwrap();
        let out = dir.join("disabled_es.img");
        build_image(&BuildOptions {
            output: out.clone(),
            init_bin,
            kernel: None,
            modules_dir: Some(mod_dir),
            firmware_dir: None,
            config: GeneratorConfig {
                compression: Compression::None,
                ..disabled_es_cfg
            },
        })
        .unwrap();
        let report = inspect_image(&out, true).unwrap();
        assert!(
            !report
                .entries
                .iter()
                .any(|e| e.name == "bin/busybox" || e.name == "bin/sh")
        );
        assert!(!report.init_config.unwrap().emergency_shell_enabled());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pkl_network_teardown_defaults_true_and_parses_false() {
        let default_cfg: GeneratorConfig = parse_pkl("network = new Dynamic { enable = true }");
        assert!(default_cfg.network.teardown);

        let keep_up_cfg: GeneratorConfig =
            parse_pkl("network = new Dynamic { enable = true\nteardown = false }");
        assert!(!keep_up_cfg.network.teardown);
    }
}
