use super::{BuildOptions, BuildStats, CompressedSink};
use rooster_common::cpio::CpioWriter;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

#[derive(clap::Args, Default, Debug)]
pub struct Layers {
    /// Write additional universal drivers and replacement indexes for the fallback entry
    #[arg(long, value_name = "PATH", conflicts_with = "universal")]
    pub fallback_output: Option<PathBuf>,
    /// Put init, configuration and bundled tools in a shared first archive
    #[arg(long, value_name = "PATH")]
    pub common_output: Option<PathBuf>,
    /// Put normal boot firmware in a separate shared archive
    #[arg(long, value_name = "PATH")]
    pub firmware_output: Option<PathBuf>,
}

impl Layers {
    pub fn validate(&self, opts: &BuildOptions) -> io::Result<()> {
        if self.fallback_output.is_some() && opts.config.universal {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--fallback-output requires a host-specific build (universal is enabled)",
            ));
        }
        let mut paths = HashSet::new();
        for path in [
            self.common_output.as_ref(),
            Some(&opts.output),
            self.firmware_output.as_ref(),
            self.fallback_output.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            let dir = parent(path);
            fs::create_dir_all(dir)?;
            let name = path.file_name().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "expected output filename")
            })?;
            // The ESP normally uses case-insensitive FAT.
            if !paths.insert(dir.canonicalize()?.join(name.to_ascii_lowercase())) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "layer outputs must have distinct paths",
                ));
            }
            if let Ok(meta) = path.symlink_metadata()
                && !meta.is_file()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("expected regular file at {}", path.display()),
                ));
            }
        }
        Ok(())
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

// Keep build failures from publishing only part of a split image. Shared paths
// may already be in use by another kernel, so never replace their contents.
pub(super) struct Output {
    pub stats: BuildStats,
    staged: Option<NamedTempFile>,
    shared: bool,
}

impl Output {
    pub fn start(
        opts: &BuildOptions,
        path: &Path,
        shared: bool,
        workers: u32,
    ) -> io::Result<(Self, CpioWriter<CompressedSink>)> {
        // Stage on the destination filesystem so publication is a single rename.
        let staged = NamedTempFile::new_in(parent(path))?;
        let file = staged.as_file().try_clone()?;
        let sink = CompressedSink::new(
            file,
            opts.config.compression,
            opts.config.compression_level,
            if shared { 0 } else { workers },
        )?;
        let stats = BuildStats {
            output: path.to_owned(),
            compression: opts.config.compression,
            entry_count: 0,
            module_count: 0,
            firmware_count: 0,
            cpio_bytes: 0,
            output_bytes: 0,
        };
        Ok((
            Self {
                stats,
                staged: Some(staged),
                shared,
            },
            CpioWriter::new(sink),
        ))
    }

    pub fn finish(
        mut self,
        writer: CpioWriter<CompressedSink>,
        entries: usize,
    ) -> io::Result<Self> {
        self.stats.entry_count = entries;
        let (sink, total) = writer.finish()?;
        sink.finish()?;
        self.stats.cpio_bytes = total;
        let path = &self.stats.output;
        let tmp = self.staged.as_ref().unwrap();
        self.stats.output_bytes = tmp.as_file().metadata()?.len();
        if self.shared && path.try_exists()? {
            if !identical(tmp.reopen()?, File::open(path)?)? {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "shared image {} differs, use a new filename to preserve existing boot entries",
                        path.display()
                    ),
                ));
            }
            self.staged = None;
        }
        Ok(self)
    }

    pub fn publish(self) -> io::Result<BuildStats> {
        if let Some(tmp) = self.staged {
            if self.shared {
                tmp.persist_noclobber(&self.stats.output)?;
            } else {
                tmp.persist(&self.stats.output)?;
            }
        }
        Ok(self.stats)
    }
}

fn identical(mut a: File, mut b: File) -> io::Result<bool> {
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    let mut x = [0; 16384];
    let mut y = [0; 16384];
    loop {
        let n = a.read(&mut x)?;
        if n == 0 {
            return Ok(true);
        }
        b.read_exact(&mut y[..n])?;
        if x[..n] != y[..n] {
            return Ok(false);
        }
    }
}
