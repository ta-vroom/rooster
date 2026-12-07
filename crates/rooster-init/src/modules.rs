use crate::log::Logger;
use crate::syscall;
use rooster_common::kmod::{
    ModuleDep, SoftDep, glob_match, normalize_mod_name, parse_modules_dep, parse_modules_softdep,
};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

pub trait ModuleBackend {
    fn load_file(&self, path: &Path, params: &str) -> io::Result<()>;
}

pub struct KernelBackend;

impl ModuleBackend for KernelBackend {
    fn load_file(&self, path: &Path, params: &str) -> io::Result<()> {
        let file = File::open(path)?;
        match syscall::finit_module(file.as_raw_fd(), params, 0) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

type AliasEntry = (Range<usize>, usize, Range<usize>);
type AliasRangeVec = Vec<AliasEntry>;

struct PrefixBucket {
    sub_len: usize,
    by_sub: HashMap<String, AliasRangeVec>,
    rest: AliasRangeVec,
}

type AliasRangeMap = HashMap<String, PrefixBucket>;

pub struct ModuleLoader<B: ModuleBackend> {
    modules_dir: PathBuf,
    deps_loaded: bool,
    deps: HashMap<String, ModuleDep>,
    softdeps: HashMap<String, SoftDep>,
    aliases_loaded: bool,
    alias_source: String,
    aliases_by_prefix: AliasRangeMap,
    wildcard_aliases: AliasRangeVec,
    seen_modaliases: HashSet<String>,
    builtins_loaded: bool,
    raw_builtins: Vec<String>,
    builtins: HashSet<String>,
    blacklist: HashSet<String>,
    module_params: HashMap<String, Vec<String>>,
    loaded: HashSet<String>,
    loading: HashSet<String>,
    backend: B,
}

fn has_glob_meta(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, b'*' | b'?' | b'['))
}

fn sub_prefix_len_for_bus(bus: &str) -> usize {
    match bus {
        "pci" => 13, // "pci:v0000XXXX"
        "usb" => 9,  // "usb:vXXXX"
        _ => 0,
    }
}

fn parse_alias_ranges(src: &str) -> (AliasRangeMap, AliasRangeVec) {
    let mut by_prefix: AliasRangeMap = HashMap::new();
    let mut wildcard: AliasRangeVec = Vec::new();
    let base = src.as_ptr() as usize;

    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        if kind != "alias" {
            continue;
        }
        let (Some(pattern), Some(mod_name)) = (parts.next(), parts.next()) else {
            continue;
        };

        let pat_start = pattern.as_ptr() as usize - base;
        let pat_range = pat_start..(pat_start + pattern.len());
        let lit_len = pattern.find(['*', '?', '[']).unwrap_or(pattern.len());
        let mod_start = mod_name.as_ptr() as usize - base;
        let mod_range = mod_start..(mod_start + mod_name.len());

        if let Some((prefix, _)) = pattern.split_once(':')
            && !has_glob_meta(prefix)
        {
            let bucket = by_prefix
                .entry(prefix.to_string())
                .or_insert_with(|| PrefixBucket {
                    sub_len: sub_prefix_len_for_bus(prefix),
                    by_sub: HashMap::new(),
                    rest: Vec::new(),
                });
            if bucket.sub_len > 0
                && lit_len >= bucket.sub_len
                && let Some(sub) = pattern.get(..bucket.sub_len)
            {
                bucket
                    .by_sub
                    .entry(sub.to_string())
                    .or_default()
                    .push((pat_range, lit_len, mod_range));
            } else {
                bucket.rest.push((pat_range, lit_len, mod_range));
            }
        } else {
            wildcard.push((pat_range, lit_len, mod_range));
        }
    }

    (by_prefix, wildcard)
}

impl<B: ModuleBackend> ModuleLoader<B> {
    pub fn from_dir(
        modules_dir: PathBuf,
        builtins: impl IntoIterator<Item = String>,
        blacklist: HashSet<String>,
        module_params: HashMap<String, Vec<String>>,
        backend: B,
    ) -> Self {
        Self {
            modules_dir,
            deps_loaded: false,
            deps: HashMap::new(),
            softdeps: HashMap::new(),
            aliases_loaded: false,
            alias_source: String::new(),
            aliases_by_prefix: HashMap::new(),
            wildcard_aliases: Vec::new(),
            seen_modaliases: HashSet::new(),
            builtins_loaded: false,
            raw_builtins: builtins.into_iter().collect(),
            builtins: HashSet::new(),
            blacklist,
            module_params,
            loaded: HashSet::new(),
            loading: HashSet::new(),
            backend,
        }
    }

    fn ensure_builtins_loaded(&mut self) {
        if self.builtins_loaded {
            return;
        }
        self.builtins_loaded = true;
        self.builtins = self
            .raw_builtins
            .drain(..)
            .map(|s| normalize_mod_name(&s))
            .collect();
        if let Ok(content) = fs::read_to_string(self.modules_dir.join("modules.builtin")) {
            for line in content.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    self.builtins.insert(normalize_mod_name(trimmed));
                }
            }
        }
    }

    fn ensure_deps_loaded(&mut self) {
        if self.deps_loaded {
            return;
        }
        self.deps_loaded = true;
        self.deps = fs::read_to_string(self.modules_dir.join("modules.dep"))
            .map(|s| parse_modules_dep(&s))
            .unwrap_or_default();
        self.softdeps = fs::read_to_string(self.modules_dir.join("modules.softdep"))
            .map(|s| parse_modules_softdep(&s))
            .unwrap_or_default();
    }

    fn ensure_aliases_loaded(&mut self) {
        if self.aliases_loaded {
            return;
        }
        self.aliases_loaded = true;
        if let Ok(src) = fs::read_to_string(self.modules_dir.join("modules.alias")) {
            let (by_prefix, wildcard) = parse_alias_ranges(&src);
            self.alias_source = src;
            self.aliases_by_prefix = by_prefix;
            self.wildcard_aliases = wildcard;
        }
    }

    pub fn load_module(&mut self, name: &str, logger: Option<&Logger>) -> io::Result<()> {
        let norm = normalize_mod_name(name);
        if norm.is_empty() || self.loaded.contains(&norm) {
            return Ok(());
        }
        self.ensure_builtins_loaded();
        if self.builtins.contains(&norm)
            || self.blacklist.contains(&norm)
            || self.loading.contains(&norm)
        {
            return Ok(());
        }

        self.ensure_deps_loaded();

        let Some(entry) = self.deps.get(&norm).cloned() else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("module '{norm}' not found in modules.dep"),
            ));
        };

        self.loading.insert(norm.clone());

        // Best-effort pre softdeps.
        if let Some(sd) = self.softdeps.get(&norm).cloned() {
            for pre in sd.pre {
                if let Err(e) = self.load_module(&pre, logger)
                    && let Some(l) = logger
                {
                    l.debug(&format!("softdep pre '{pre}' for '{norm}' skipped: {e}"));
                }
            }
        }

        // Hard dependencies.
        for dep in &entry.deps {
            if let Err(e) = self.load_module(dep, logger) {
                self.loading.remove(&norm);
                return Err(e);
            }
        }

        let params = self
            .module_params
            .get(&norm)
            .map(|v| v.join(" "))
            .unwrap_or_default();
        let ko_path = self.modules_dir.join(&entry.path);
        let res = self.backend.load_file(&ko_path, &params);
        self.loading.remove(&norm);

        match res {
            Ok(()) => {
                self.loaded.insert(norm.clone());
                if let Some(l) = logger {
                    l.debug(&format!("loaded module {norm}"));
                }
            }
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("finit_module({}): {e}", ko_path.display()),
                ));
            }
        }

        // Best-effort post softdeps.
        if let Some(sd) = self.softdeps.get(&norm).cloned() {
            for post in sd.post {
                if let Err(e) = self.load_module(&post, logger)
                    && let Some(l) = logger
                {
                    l.debug(&format!("softdep post '{post}' for '{norm}' skipped: {e}"));
                }
            }
        }

        Ok(())
    }

    pub fn load_by_modalias(&mut self, modalias: &str, logger: Option<&Logger>) {
        if !self.seen_modaliases.insert(modalias.to_string()) {
            return;
        }
        self.ensure_aliases_loaded();

        let prefix_bucket = modalias
            .split_once(':')
            .and_then(|(prefix, _)| self.aliases_by_prefix.get(prefix));

        let mut matched: Vec<String> = Vec::new();
        let check_slice = |entries: &[(Range<usize>, usize, Range<usize>)],
                           alias_source: &str,
                           matched: &mut Vec<String>| {
            for (pat_range, lit_len, mod_range) in entries {
                let pattern = &alias_source[pat_range.clone()];
                if modalias.starts_with(&pattern[..*lit_len]) && glob_match(pattern, modalias) {
                    let mod_name = normalize_mod_name(&alias_source[mod_range.clone()]);
                    if !matched.contains(&mod_name) {
                        matched.push(mod_name);
                    }
                }
            }
        };

        if let Some(bucket) = prefix_bucket {
            if bucket.sub_len > 0
                && let Some(sub_key) = modalias.get(..bucket.sub_len)
                && let Some(sub_entries) = bucket.by_sub.get(sub_key)
            {
                check_slice(sub_entries, &self.alias_source, &mut matched);
            }
            check_slice(&bucket.rest, &self.alias_source, &mut matched);
        }
        check_slice(&self.wildcard_aliases, &self.alias_source, &mut matched);
        for mod_name in matched {
            if let Err(e) = self.load_module(&mod_name, logger)
                && let Some(l) = logger
            {
                l.debug(&format!("modalias '{modalias}' -> '{mod_name}': {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct MockBackend {
        calls: RefCell<Vec<(PathBuf, String)>>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl ModuleBackend for MockBackend {
        fn load_file(&self, path: &Path, params: &str) -> io::Result<()> {
            self.calls
                .borrow_mut()
                .push((path.to_path_buf(), params.to_string()));
            Ok(())
        }
    }

    fn setup_temp_moddir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rooster_mod_test_{}_{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_hard_and_soft_deps_and_respects_blacklist_builtin_cycle() {
        let dir = setup_temp_moddir("deps");
        fs::write(
            dir.join("modules.dep"),
            "\
kernel/a.ko: kernel/b.ko kernel/builtin_mod.ko
kernel/b.ko: kernel/c.ko
kernel/c.ko: kernel/a.ko
kernel/pre_mod.ko:
kernel/post_mod.ko:
kernel/bad_mod.ko:
",
        )
        .unwrap();
        fs::write(
            dir.join("modules.softdep"),
            "softdep a pre: pre_mod missing_pre post: post_mod\n",
        )
        .unwrap();
        fs::write(dir.join("modules.alias"), "alias pci:v1234* a\n").unwrap();

        let builtins: HashSet<String> = ["builtin_mod".to_string()].into_iter().collect();
        let blacklist: HashSet<String> = ["bad_mod".to_string()].into_iter().collect();
        let mut params = HashMap::new();
        params.insert(
            "a".to_string(),
            vec!["foo=1".to_string(), "bar=2".to_string()],
        );

        let mut loader =
            ModuleLoader::from_dir(dir.clone(), builtins, blacklist, params, MockBackend::new());
        loader.load_by_modalias("pci:v1234abcd", None);
        loader.load_module("bad-mod", None).unwrap();

        let calls = loader.backend.calls.borrow();
        let loaded_paths: Vec<String> = calls
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            loaded_paths,
            vec!["pre_mod.ko", "c.ko", "b.ko", "a.ko", "post_mod.ko"]
        );
        assert_eq!(calls[3].1, "foo=1 bar=2");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn indexes_aliases_by_prefix_supports_wildcards_and_deduplicates_modaliases() {
        let dir = setup_temp_moddir("alias_index");
        fs::write(
            dir.join("modules.dep"),
            "\
kernel/pci_drv.ko:
kernel/usb_drv.ko:
kernel/wild_drv.ko:
kernel/crypto_drv.ko:
",
        )
        .unwrap();
        fs::write(
            dir.join("modules.alias"),
            "\
alias pci:v00001AF4d00001001* pci_drv
alias usb:v1234p5678* usb_drv
alias *:v9999* wild_drv
alias crypto-aes* crypto_drv
",
        )
        .unwrap();

        let mut loader = ModuleLoader::from_dir(
            dir.clone(),
            ["ext4-fs".to_string()],
            HashSet::new(),
            HashMap::new(),
            MockBackend::new(),
        );
        assert!(!loader.builtins_loaded);

        // Built-in module must normalize builtins lazily without loading modules.dep or modules.alias.
        loader.load_module("ext4_fs", None).unwrap();
        assert!(loader.builtins_loaded);
        assert!(!loader.deps_loaded);
        assert!(!loader.aliases_loaded);

        // Prefix-indexed lookup + duplicate suppression on repeated modalias.
        loader.load_by_modalias("pci:v00001AF4d00001001sv00001AF4", None);
        assert!(loader.aliases_loaded);
        assert!(loader.deps_loaded);
        assert!(loader.aliases_by_prefix.contains_key("pci"));
        assert!(loader.aliases_by_prefix.contains_key("usb"));
        assert_eq!(loader.wildcard_aliases.len(), 2);

        loader.load_by_modalias("pci:v00001AF4d00001001sv00001AF4", None);
        // Wildcard prefix lookup (glob in prefix before ':').
        loader.load_by_modalias("acpi:v9999foo", None);
        // Alias without ':' (e.g. crypto-*).
        loader.load_by_modalias("crypto-aes-xts", None);

        let calls = loader.backend.calls.borrow();
        let loaded_paths: Vec<String> = calls
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(
            loaded_paths,
            vec!["pci_drv.ko", "wild_drv.ko", "crypto_drv.ko"]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn loads_modules_builtin_file_lazily_and_matches_pci_usb_subbuckets() {
        let dir = setup_temp_moddir("builtins_subbucket");
        fs::write(
            dir.join("modules.dep"),
            "kernel/virtio_blk.ko:\nkernel/usb_storage.ko:\nkernel/builtin_xfs.ko:\n",
        )
        .unwrap();
        fs::write(
            dir.join("modules.alias"),
            "alias pci:v00001AF4d00001001* virtio_blk\nalias usb:v1D6Bp0002* usb_storage\n",
        )
        .unwrap();
        fs::write(dir.join("modules.builtin"), "builtin-xfs\n").unwrap();

        let mut loader = ModuleLoader::from_dir(
            dir.clone(),
            Vec::<String>::new(),
            HashSet::new(),
            HashMap::new(),
            MockBackend::new(),
        );
        loader.load_module("builtin_xfs", None).unwrap();
        assert!(!loader.deps_loaded);

        loader.load_by_modalias("pci:v00001AF4d00001001sv00000000", None);
        loader.load_by_modalias("usb:v1D6Bp0002d0600", None);

        let calls = loader.backend.calls.borrow();
        let loaded_paths: Vec<String> = calls
            .iter()
            .map(|(p, _)| p.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(loaded_paths, vec!["virtio_blk.ko", "usb_storage.ko"]);

        let _ = fs::remove_dir_all(&dir);
    }
}
