//! Offline comparison for tests/bench-layers.py, adapted from investigate/composable-initramfs.
use clap::Parser;
use rooster_common::cpio::{CpioEntry, CpioWriter, read_cpio_entries};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Error, ErrorKind};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

#[derive(Parser)]
struct Options {
    #[arg(long)]
    out: PathBuf,
    #[arg(required = true, num_args = 2..)]
    images: Vec<PathBuf>,
}

fn main() -> io::Result<()> {
    let options = Options::parse();
    layers(&options.out, &options.images)
}

const LEVEL: i32 = 3;

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

fn archive<'a>(entries: impl IntoIterator<Item = &'a CpioEntry>) -> io::Result<Vec<u8>> {
    let mut writer = CpioWriter::new(Vec::new());
    for e in entries {
        if e.is_dir() {
            writer.add_dir(&e.name, e.mode)?;
        } else if e.is_file() {
            writer.add_file(&e.name, e.mode, &e.data)?;
        } else if e.is_symlink() {
            let target = std::str::from_utf8(&e.data).map_err(|_| invalid("non-UTF8 link"))?;
            writer.add_symlink(&e.name, target)?;
        } else {
            return Err(invalid("unsupported file type"));
        }
    }
    Ok(writer.finish()?.0)
}

fn parse(raw: &[u8]) -> io::Result<Vec<CpioEntry>> {
    let entries = read_cpio_entries(raw)?;
    // Rooster's reader stops at the first trailer. Refuse additional archives,
    // hardlinks, or metadata we could silently lose by rewriting the input.
    if archive(&entries)? != raw {
        return Err(invalid("expected one canonical Rooster newc archive"));
    }
    let mut seen = HashMap::new();
    for e in &entries {
        if e.name
            .split('/')
            .any(|s| matches!(s, "" | "." | "..") || s.contains('\0'))
            || seen.insert(e.name.as_str(), e.is_dir()).is_some()
        {
            return Err(invalid("invalid or duplicate path"));
        }
        if let Some((parent, _)) = e.name.rsplit_once('/')
            && seen.get(parent) != Some(&true)
        {
            return Err(invalid("missing parent directory"));
        }
    }
    Ok(entries)
}

fn common_paths(images: &[Vec<CpioEntry>]) -> HashSet<&str> {
    let mut common: HashMap<_, _> = images[0].iter().map(|e| (e.name.as_str(), e)).collect();
    for entries in &images[1..] {
        let index: HashMap<_, _> = entries.iter().map(|e| (e.name.as_str(), e)).collect();
        common.retain(|name, entry| index.get(name) == Some(entry));
    }
    // Parents precede children. If a directory mode varies, move its
    // entire subtree to the version archives so the base stays unpackable.
    let mut paths = HashSet::new();
    for e in &images[0] {
        if common.contains_key(e.name.as_str())
            && e.name
                .rsplit_once('/')
                .is_none_or(|(p, _)| paths.contains(p))
        {
            paths.insert(e.name.as_str());
        }
    }
    paths
}

fn compress(raw: &[u8]) -> io::Result<Vec<u8>> {
    zstd::stream::encode_all(raw, LEVEL)
}

fn layers(out: &Path, paths: &[PathBuf]) -> io::Result<()> {
    let mut images = Vec::new();
    let mut actual = 0;
    let mut baseline = 0;
    for path in paths {
        let input = fs::read(path)?;
        let raw = zstd::stream::decode_all(&input[..])?;
        actual += input.len();
        baseline += compress(&raw)?.len();
        images.push(parse(&raw)?);
    }
    let common = common_paths(&images);
    let shared = |e: &&CpioEntry| common.contains(e.name.as_str());
    let base = compress(&archive(images[0].iter().filter(shared))?)?;
    fs::DirBuilder::new().mode(0o700).create(out)?;
    fs::write(out.join("common.img"), &base)?;
    let mut total = base.len();
    println!("common.img\t{} bytes\t{} entries", base.len(), common.len());
    for (i, entries) in images.iter().enumerate() {
        let name = format!("{}.img", i + 1);
        let delta = compress(&archive(entries.iter().filter(|e| !shared(e)))?)?;
        fs::write(out.join(&name), &delta)?;
        total += delta.len();
        println!("{name}\t{} bytes\t{}", delta.len(), paths[i].display());
    }
    println!("input={actual} normalized_zstd3={baseline} layered={total}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(mode: u32, driver: &[u8]) -> Vec<CpioEntry> {
        let mut w = CpioWriter::new(Vec::new());
        w.add_file("init", 0o755, b"same").unwrap();
        w.add_dir("lib", mode).unwrap();
        w.add_file("lib/module", 0o644, driver).unwrap();
        w.add_symlink("lib/link", "module").unwrap();
        parse(&w.finish().unwrap().0).unwrap()
    }

    #[test]
    fn shared_and_private_archives_reconstruct_each_tree() {
        let mut images = [
            fixture(0o755, b"a"),
            fixture(0o755, b"b"),
            fixture(0o755, b"a"),
        ];
        images[2].pop();
        let common = common_paths(&images);
        assert_eq!(common, HashSet::from(["init", "lib"]));
        let base = archive(
            images[0]
                .iter()
                .filter(|e| common.contains(e.name.as_str())),
        )
        .unwrap();
        for entries in &images {
            let delta =
                archive(entries.iter().filter(|e| !common.contains(e.name.as_str()))).unwrap();
            let mut tree = read_cpio_entries(&base[..]).unwrap();
            tree.extend(read_cpio_entries(&delta[..]).unwrap());
            assert_eq!(&tree, entries);
        }
    }

    #[test]
    fn different_parent_modes_keep_children_private() {
        let images = [fixture(0o755, b"a"), fixture(0o700, b"a")];
        assert_eq!(common_paths(&images), HashSet::from(["init"]));
    }

    #[test]
    fn reject_duplicate_names_and_extra_archives() {
        let mut entries = fixture(0o755, b"a");
        let single = archive(&entries).unwrap();
        assert!(parse(&single.repeat(2)).is_err());
        entries.push(entries[0].clone());
        assert!(parse(&archive(&entries).unwrap()).is_err());
    }
}
